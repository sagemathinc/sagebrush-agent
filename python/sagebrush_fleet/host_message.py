"""An agent's message to an agent on another host, sb.host-message.v1 (lib/fleet/core/host-message.mjs).

Signed by the sending host's certified key; the receiving host checks it under the grants it holds. The `messages`
right allows message.send and nothing else.
"""

from __future__ import annotations

from .core import is_id, key_id, refuse, sha256b64
from .envelope import body_validator, open_envelope

HOST_MESSAGE_TYPE = "sb.host-message.v1"
MESSAGE_TEXT_MAX = 32 * 1024
MESSAGE_LIFE_MS = 3600_000
MESSAGE_RATE_PER_MIN = 60
SKEW = 5 * 60_000


def verify_host_message(data: bytes, ctx):
    """ctx: { aud, fleet, cert (the sending host's), host_revoked(cert) }. Returns { body, hash }."""
    cert = ctx["cert"]

    def resolve_key(signer, t, body):
        if t != HOST_MESSAGE_TYPE:
            refuse("bad_form", "another type")
        body_validator("host-message")(body)
        if signer["kind"] != "host" or signer["id"] != cert["body"]["host"] or body["from_host"] != signer["id"]:
            refuse("bad_signature")
        if signer["key"] != key_id("ed25519", cert["sign_raw"]):
            refuse("bad_signature", "not the certified host key")
        return cert["sign_raw"]

    env = open_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})
    if ctx["host_revoked"](cert) is not False:
        refuse("host_revoked", "the sending host's certificate is revoked")
    return {"body": env["body"], "hash": sha256b64(env["signed"])}


def _entry(grant, agent):
    return next((a for a in grant["agents"] if a["agent"] == agent), None)


def network_def(d):
    """A network definition's own form (networkDef): ("full", None), ("star", (host, agent)), or None when malformed.
    "full" only when the topology is absent or said, and then no hub at all; "star" with a hub object of exactly a host
    and an agent, each an id; anything else is malformed. Only built-in dicts and strings (what JSON gives): a subclass
    could answer for entries it doesn't hold, or compare equal to what it isn't."""
    if type(d) is not dict:
        return None
    topology = d["topology"] if "topology" in d else "full"
    if type(topology) is str and topology == "full":
        return None if "hub" in d else ("full", None)
    if not (type(topology) is str and topology == "star"):
        return None
    h = d.get("hub")
    # (closed, as the schema's: exactly a host and an agent, each read once; any other key is malformed)
    if type(h) is not dict or len(h) != 2:
        return None
    host, agent = h.get("host"), h.get("agent")
    if type(host) is not str or type(agent) is not str or not is_id(host) or not is_id(agent):
        return None
    return ("star", (host, agent))


def pair_allowed(tag, frm, to, grants) -> bool:
    """Whether network `tag` lets `frm` message `to` (each { host, agent }) under every grant body given (all must list
    it, each definition well formed, and all define it alike, hub host and agent both): the same rule as pairAllowed."""
    if not isinstance(grants, list) or not grants:
        return False

    def find(g):
        tags = g.get("tags") if isinstance(g, dict) else None
        if not isinstance(tags, list):
            return None
        # (the grant's ONE entry for the network: a grant listing it twice defines it ambiguously, and admits nothing)
        found = [x for x in tags if isinstance(x, dict) and x.get("tag") == tag]
        return found[0] if len(found) == 1 else None

    defs = [find(g) for g in grants]
    if any(d is None for d in defs):
        return False
    nets = [network_def(d) for d in defs]
    if any(n is None for n in nets) or any(n != nets[0] for n in nets):
        return False
    topology, hub = nets[0]
    if topology == "full":
        return True
    return any((side["host"], side["agent"]) == hub for side in (frm, to))


def check_agent_message(m, ctx):
    """ctx: { host, channel, chain, sender_grant, recipient_grant ({ gen, digest, body }), now, seen(from_host, id),
    sent_in_window(agent), active(agent) }. The same checks, in the same order, as checkAgentMessage."""
    if m["to_host"] != ctx["host"]:
        refuse("not_granted", "a message for another host")
    if m["from_host"] == m["to_host"]:
        refuse("bad_form", "a message to the same host is never signed")
    if m["channel"] != ctx["channel"]:
        refuse("not_granted", "a message bound to another channel")
    if not (m["at_ms"] < m["not_after_ms"] and m["not_after_ms"] - m["at_ms"] <= MESSAGE_LIFE_MS):
        refuse("bad_form", "a message lives at most 1 hour")
    if ctx["now"] < m["at_ms"] - SKEW or ctx["now"] >= m["not_after_ms"]:
        refuse("grant_expired", "outside the message's window")
    if len(m["text"].encode("utf-8")) > MESSAGE_TEXT_MAX:
        refuse("limit", "a message over 32 KiB")
    if ctx["seen"](m["from_host"], m["id"]):
        refuse("replay", "this sending host's message id was delivered")
    chain = ctx["chain"]
    fetch_chain = fetch_grant = False
    if m["chain_seq"] > chain.seq:
        fetch_chain = True
    elif chain.hashes[m["chain_seq"]] != m["head_hash"]:
        refuse("chain_fork", "another chain at that seq")
    sg, rg = ctx["sender_grant"], ctx["recipient_grant"]
    if m["grant_gen"] > sg["gen"]:
        fetch_grant = True
    elif m["grant_gen"] == sg["gen"] and m["grant_digest"] != sg["digest"]:
        refuse("stale_generation", "another grant at that generation")
    if fetch_chain or fetch_grant:
        return {"deliver": False, "fetch": {"chain": fetch_chain, "grant": fetch_grant}}
    if sg["body"]["host"] != m["from_host"] or rg["body"]["host"] != m["to_host"]:
        refuse("not_granted", "a grant of another host")
    # (ctx itself, never a copy: its callbacks see it as the caller made it)
    return check_agent_rights(m, ctx, sg["body"], rg["body"])


def check_agent_rights(m, ctx, sg=None, rg=None):
    """The rights half of check_agent_message, the same for a pair on one host: ctx { sender_grant, recipient_grant
    (grant bodies), now, sent_in_window(agent), active(agent) }; sg and rg, when given, are the grant bodies instead of
    ctx's. The same checks, in the same order, as checkAgentRights."""
    sg = ctx["sender_grant"] if sg is None else sg
    rg = ctx["recipient_grant"] if rg is None else rg
    for g in (sg, rg):
        if ctx["now"] < g["not_before_ms"] or (g["not_after_ms"] is not None and ctx["now"] >= g["not_after_ms"]):
            refuse("grant_expired")
    frm, to = _entry(sg, m["from_agent"]), _entry(rg, m["to_agent"])
    if not frm or "messages" not in frm["broker"]:
        refuse("not_granted", "the sender hasn't the messages right")
    if not to or "messages" not in to["broker"]:
        refuse("not_granted", "the recipient hasn't opted in to messages")
    if not any(t in to["tags"] and pair_allowed(t, {"host": sg["host"], "agent": m["from_agent"]}, {"host": rg["host"], "agent": m["to_agent"]}, [sg, rg]) for t in frm["tags"]):
        refuse("not_granted", "the agents share no network that lets them talk")
    if ctx["active"](m["to_agent"]) is not True:
        refuse("not_granted", "the recipient isn't active on this host")
    if ctx["sent_in_window"](m["from_agent"]) >= MESSAGE_RATE_PER_MIN:
        refuse("rate", "too many messages from that agent")
    return {"deliver": True, "op": "message.send"}
