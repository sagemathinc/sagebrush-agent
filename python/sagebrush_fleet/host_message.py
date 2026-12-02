"""An agent's message to an agent on another host, sb.host-message.v1 (lib/fleet/core/host-message.mjs).

Signed by the sending host's certified key; the receiving host checks it under the grants it holds. The `messages`
right allows message.send and nothing else.
"""

from __future__ import annotations

from .core import key_id, refuse, sha256b64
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
    for g in (sg["body"], rg["body"]):
        if ctx["now"] < g["not_before_ms"] or (g["not_after_ms"] is not None and ctx["now"] >= g["not_after_ms"]):
            refuse("grant_expired")
    frm, to = _entry(sg["body"], m["from_agent"]), _entry(rg["body"], m["to_agent"])
    if not frm or "messages" not in frm["broker"]:
        refuse("not_granted", "the sender hasn't the messages right")
    if not to or "messages" not in to["broker"]:
        refuse("not_granted", "the recipient hasn't opted in to messages")
    if not any(t in to["tags"] for t in frm["tags"]):
        refuse("not_granted", "the agents share no tag")
    if ctx["active"](m["to_agent"]) is not True:
        refuse("not_granted", "the recipient isn't active on this host")
    if ctx["sent_in_window"](m["from_agent"]) >= MESSAGE_RATE_PER_MIN:
        refuse("rate", "too many messages from that agent")
    return {"deliver": True, "op": "message.send"}
