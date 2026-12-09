"""The reference verifiers for objects outside the device chain (lib/fleet/core/verify.mjs; r2.4 §3, §3.7, §4).

Each takes the envelope's bytes and the verifier's own state and returns the verified body, or raises a FleetError
whose code is in schema/fleet/reasons.json. Recording a use (an op_id, an approval) is the caller's.
"""

from __future__ import annotations

import math
import re

from .chain import check_repo_key, device_key, lease_key_at, repo_key_fp, require_tier, service_key_at
from .core import b64, canon_text, check_public_key, concat, enc, key_id, refuse, sha256, sha256b64, unb64, verify_strict
from .envelope import body_validator, open_envelope, opened, parse_envelope

B32 = "abcdefghijklmnopqrstuvwxyz234567"
TEN_MIN = 10 * 60_000
# (a signed write's sign-in: at most 15 minutes old and at most the 5-minute clock skew ahead, as lib/fleet/core's
#  AUTH_MAX_AGE_MS and AUTH_SKEW_MS)
AUTH_MAX_AGE_MS = 15 * 60_000
AUTH_SKEW_MS = 5 * 60_000


def host_fingerprint(host: str, sign_raw: bytes, enc_raw: bytes) -> bytes:
    return sha256(concat("sagebrush.fp.v1\nhost\n", host, "\n", sign_raw, enc_raw))


def device_fingerprint(fleet: str, device: str, raw: bytes) -> bytes:
    return sha256(concat("sagebrush.fp.v1\ndevice\n", fleet, "\n", device, "\n", raw))


def show_fingerprint(full: bytes) -> str:
    """The first 100 bits, 20 base32 characters in groups of 4."""
    acc = int.from_bytes(full[:13], "big") >> (13 * 8 - 100)
    s = "".join(B32[(acc >> (5 * i)) & 31] for i in range(19, -1, -1))
    return "-".join(s[i:i + 4] for i in range(0, 20, 4))


# ---- shared steps

def open_by_device(data: bytes, ctx, type_: str, schema: str, allow_removed: bool = False):
    """Open a device-signed object: the signer counts at the body's chain_seq and at the pinned head (§2.3)."""
    found = {}

    def resolve_key(signer, t, body):
        if t != type_:
            refuse("bad_form", "another type")
        body_validator(schema)(body)
        try:
            found["device"] = device_key(ctx["chain"], signer, body.get("chain_seq"))
        except Exception as e:  # noqa: BLE001 (re-raised unless it is the one allowed refusal)
            # (a revocation from a since-removed device still holds: obeying one only narrows, §2.3)
            if not (allow_removed and getattr(e, "code", None) == "device_removed"):
                raise
            found["device"] = ctx["chain"].devices[signer["id"]]
        return found["device"].raw

    env = open_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})
    env["device"] = found["device"]
    return env


def in_force(body, now):
    if "not_before_ms" in body and now < body["not_before_ms"]:
        refuse("grant_expired", "not yet in force")
    if body.get("not_after_ms") is not None and now >= body["not_after_ms"]:
        refuse("grant_expired")


def fresh_auth(ctx, body):
    if ctx.get("check_auth_time") and not (ctx["now"] - body["auth_time_ms"] <= AUTH_MAX_AGE_MS and body["auth_time_ms"] <= ctx["now"] + AUTH_SKEW_MS):
        refuse("stale_auth")


# ---- bound keys and browser-session records (lib/fleet/core/verify.mjs openByBound, openBrowserSession;
# device-binding-and-browser-channel-d1.md §2, §3)

def _safe(v) -> bool:
    return type(v) is int and abs(v) <= 2**53 - 1


def open_by_bound(data: bytes, ctx, type_: str, schema: str):
    """A record signed by the channel-sign key of a live bind entry in the pinned chain, in openByBound's order."""
    p = parse_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"]})
    signer, body = p.env["signer"], p.env["body"]
    if p.env["type"] != type_:
        refuse("bad_form", "another type")
    if signer["kind"] != "bound":
        refuse("bad_signature", "not a bound signer")
    chain = ctx["chain"]
    b = chain.bindings.get(signer["id"])
    if b is None:
        refuse("device_unknown", "no such binding in the pinned chain")
    root = chain.devices.get(b.device)
    if b.seq_ended is not None or root is None or root.removed is not None:
        refuse("device_removed", "the binding has ended, or its root device was removed")
    k = next((x for x in b.bound if x.purpose == "channel-sign"), None)
    if k is None:
        refuse("bad_signature", "the binding has no channel-sign key")
    if signer["key"] != k.key_id:
        refuse("bad_signature", "not the binding's channel-sign key")
    if not verify_strict(k.raw, p.signed, p.sig):
        refuse("bad_signature")
    body_validator(schema)(body)
    if "account" in body and b.account is not None and body["account"] != b.account:
        refuse("bad_form", "another account than the binding's")
    if not _safe(body.get("not_before_ms")) or not _safe(body.get("not_after_ms")):
        refuse("bad_form", "a bound record has a time window")
    if body["not_before_ms"] < b.at_ms or body["not_after_ms"] > b.not_after_ms:
        refuse("grant_expired", "the record's window isn't inside its binding's")
    now = ctx["now"]
    if now < b.at_ms or now >= b.not_after_ms:
        refuse("grant_expired", "outside the binding's window")
    if now < body["not_before_ms"] or now >= body["not_after_ms"]:
        refuse("grant_expired", "outside the record's window")
    r = opened(p)
    r["binding"] = {"id": signer["id"], "binding": b}
    return r


SESSION_SUITES = ("chachapoly", "aesgcm")
SESSION_MODES = ("drive", "streams")
SESSION_SCOPES = ("agent", "host")
# (a host-scope session's key where an agent's takes its agent id: an id is 26 lowercase base32 characters, never "@")
HOST_SCOPE_KEY = "@host"
# (an agent's streams session's store slot, beside its drive session's bare id: "#" is never in an id either)
STREAMS_SLOT_SUFFIX = "#streams"


def session_slot(mode: str, scope: str, key: str) -> str:
    """The channel store slot (sessionSlot): "@host", "<agent>#streams" or "<agent>"."""
    return key + STREAMS_SLOT_SUFFIX if scope == "agent" and mode == "streams" else key


def session_scope(body):
    """The record's mode, scope and session key; the conditional rule the schema can't say (sessionScope). A host-scope
    record is the person's own host-level streams (kernel, terminal, files): they belong to the person, never to an
    agent grant (the remote-engine design)."""
    mode = body.get("mode", "drive")
    # (scope may be absent only in a drive record, meaning agent; an absent scope never upgrades)
    if mode == "streams" and "scope" not in body:
        refuse("bad_form", "a streams session names its scope")
    scope = body.get("scope", "agent")
    if not isinstance(mode, str) or mode not in SESSION_MODES or not isinstance(scope, str) or scope not in SESSION_SCOPES:
        refuse("bad_form", "a session's mode or scope")
    if scope == "agent":
        if "agent" not in body:
            refuse("bad_form", "an agent-scope session names its agent")
        return {"mode": mode, "scope": scope, "key": body["agent"], "slot": session_slot(mode, scope, body["agent"])}
    if "agent" in body:
        refuse("bad_form", "a host-scope session names no agent")
    if mode != "streams":
        refuse("bad_form", "a host-scope session is a streams session")
    return {"mode": mode, "scope": scope, "key": HOST_SCOPE_KEY, "slot": HOST_SCOPE_KEY}


def allows_streams(result) -> bool:
    """Whether a verified session may open streams (allowsStreams): its mode and its signed body's (`body` from
    open_browser_session, or `record` from the channel's accept) both say streams; nothing unsigned decides it."""
    if not isinstance(result, dict):
        return False
    signed = result["body"] if "body" in result else result.get("record")
    return result.get("mode") == "streams" and isinstance(signed, dict) and signed.get("mode") == "streams"


def open_browser_session(data: bytes, suite: str, ctx):
    """An sb.browser-session.v1 record by its device or its binding, in `suite`; then its mode and scope. Returns the
    opened record with binding, device, mode, scope and key."""
    if suite not in SESSION_SUITES:
        refuse("bad_form", "a Noise suite is chachapoly or aesgcm")
    kind = parse_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"]}).env["signer"]["kind"]
    if kind == "bound":
        env = open_by_bound(data, ctx, "sb.browser-session.v1", "browser-session")
        env["device"] = ctx["chain"].devices.get(env["binding"]["binding"].device)
    else:
        env = open_by_device(data, ctx, "sb.browser-session.v1", "browser-session")
        env["binding"] = None
    if env["body"].get("suite", "chachapoly") != suite:
        refuse("bad_form", "the record's suite isn't the one used")
    env.update(session_scope(env["body"]))
    return env


# ---- host certificates (§3.1)

def verify_host_cert(data: bytes, ctx):
    env = open_by_device(data, ctx, "sb.host-cert.v1", "host-cert")
    b = env["body"]
    sign_raw = check_public_key(unb64(b["sign_key"], 32))
    enc_raw = unb64(b["enc_key"], 32)
    if not any(enc_raw):
        refuse("bad_form", "an X25519 key of zero")
    if b64(host_fingerprint(b["host"], sign_raw, enc_raw)) != b["fingerprint"]:
        refuse("bad_form", "the fingerprint isn't this host's")
    return {"body": b, "sign_raw": sign_raw, "enc_raw": enc_raw, "hash": sha256b64(env["signed"]), "device": env["device"]}


# ---- host grants (§3.2)

AGENTS = "/.agents"
MAX_PATH, MAX_DEPTH, MAX_NAME = 1024, 32, 255
CONTROL = re.compile("[\u0000-\u001f\u007f]")


def _u16len(s: str) -> int:
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


def under_agents(p: str) -> bool:
    return p == AGENTS or p.startswith(AGENTS + "/")


def canonical_path(p) -> bool:
    """The endpoint's path rules: absolute, "/"-separated, no empty, "." or ".." names, no control characters, at most
    1024 characters (UTF-16 units, as JavaScript counts), 32 folders deep and 255 per name."""
    if not isinstance(p, str) or not p.startswith("/") or _u16len(p) > MAX_PATH:
        return False
    if p == "/":
        return True
    names = p[1:].split("/")
    if len(names) > MAX_DEPTH:
        return False
    return all(n not in ("", ".", "..") and _u16len(n) <= MAX_NAME and CONTROL.search(n) is None for n in names)


def check_networks(g):
    """A grant body's networks, the rules its schema can't state (checkNetworks): a hub exactly when the topology is
    "star"; a hub on this grant's own host is one of its agents, in that network."""
    for t in g["tags"]:
        if (t.get("topology") == "star") != ("hub" in t):
            refuse("bad_form", "a network's hub exactly when its topology is star")
        h = t.get("hub")
        if h is not None and h["host"] == g["host"] and not any(a["agent"] == h["agent"] and t["tag"] in a["tags"] for a in g["agents"]):
            refuse("bad_form", "a network's hub on this host isn't one of its agents in that network")


def narrows_only(prev, nxt) -> bool:
    """Whether `nxt` only narrows `prev` (both grant bodies): anything else widens (§2.1's native rule)."""
    if not prev:
        return False

    def sub(a, b):
        return all(x in b for x in a)

    pa = {a["agent"]: a for a in prev["agents"]}
    for a in nxt["agents"]:
        p = pa.get(a["agent"])
        if p is None or a["client"] != p["client"] or a.get("model") != p.get("model") or (a.get("root") and not p.get("root")) or not sub(a["tags"], p["tags"]) or not sub(a["broker"], p["broker"]):
            return False
        if a["spend_cap_cents"] > p["spend_cap_cents"] or canon_text(a.get("config")) != canon_text(p.get("config")):
            return False
        for s in a["workspace"]:
            if not any(q["path"] == s["path"] and (q["access"] == "write" or s["access"] == "read") for q in p["workspace"]):
                return False
    if not sub([t["tag"] for t in nxt["tags"]], [t["tag"] for t in prev["tags"]]):
        return False
    # (a network's topology: full to star narrows; star to full, or a star with another hub, widens)
    pt = {t["tag"]: t for t in prev["tags"]}
    for t in nxt["tags"]:
        p = pt[t["tag"]]
        if p.get("topology", "full") == "star" and (t.get("topology") != "star" or t.get("hub", {}).get("host") != p["hub"]["host"] or t.get("hub", {}).get("agent") != p["hub"]["agent"]):
            return False
    ps = {s["sub"]: s for s in prev["subscriptions"]}
    for s in nxt["subscriptions"]:
        p = ps.get(s["sub"])
        if p is None or s["provider"] != p["provider"] or (s.get("home") and not p.get("home")) or not sub(s["use"], p["use"]):
            return False

    def end(g):
        return math.inf if g["not_after_ms"] is None else g["not_after_ms"]

    if end(nxt) > end(prev) or nxt["not_before_ms"] < prev["not_before_ms"]:
        return False
    if nxt["offline"]["horizon_s"] > prev["offline"]["horizon_s"] or nxt["offline"]["revocation_check_s"] > prev["offline"]["revocation_check_s"]:
        return False
    # (host_engine, absent meaning false: turning it on widens, turning it off narrows)
    if nxt.get("host_engine") is True and prev.get("host_engine") is not True:
        return False
    return True


def verify_grant(data: bytes, ctx):
    """ctx: { aud, fleet, chain, cert, current: { gen, bytes, body } | None, now, check_auth_time? }."""
    env = open_by_device(data, ctx, "sb.host-grant.v1", "host-grant")
    g = env["body"]
    fresh_auth(ctx, g)
    if g["host"] != ctx["cert"]["body"]["host"] or g["cert"] != ctx["cert"]["hash"]:
        refuse("not_granted", "another host or certificate")
    cur = ctx.get("current")
    reapply = False
    if cur:
        if g["gen"] < cur["gen"]:
            refuse("stale_generation")
        if g["gen"] == cur["gen"]:
            if bytes(data) != bytes(cur["bytes"]):
                refuse("stale_generation", "the same generation, other bytes")
            reapply = True
    if (g["not_after_ms"] is None) != (g.get("no_expiry_ack") is True):
        refuse("bad_form", "no_expiry_ack exactly when not_after_ms is null")
    if g["not_after_ms"] is not None and g["not_after_ms"] <= g["not_before_ms"]:
        refuse("bad_form", "an empty lifetime")
    in_force(g, ctx["now"])
    tags = set()
    for t in g["tags"]:
        if t["tag"] in tags:
            refuse("bad_form", "a tag twice")
        tags.add(t["tag"])
    check_networks(g)
    agents = set()
    for a in g["agents"]:
        if a["agent"] in agents:
            refuse("bad_form", "an agent twice")
        agents.add(a["agent"])
        for t in a["tags"]:
            if t not in tags:
                refuse("bad_form", "an agent's tag isn't in the grant")
        paths = set()
        for s in a["workspace"]:
            if not canonical_path(s["path"]):
                refuse("bad_form", "a workspace path that isn't canonical")
            if under_agents(s["path"]):
                refuse("not_granted", "/.agents is never a workspace scope")
            if s["path"] in paths:
                refuse("bad_form", "a path twice")
            paths.add(s["path"])
    subs = set()
    for s in g["subscriptions"]:
        if s["sub"] in subs:
            refuse("bad_form", "a subscription twice")
        subs.add(s["sub"])
        for a in s["use"]:
            if a not in agents:
                refuse("bad_form", "a subscription used by an agent not in the grant")
        if s.get("home") and s["provider"] != "codex":
            refuse("bad_form", "only a codex subscription has a home")
    widens = not narrows_only(cur["body"] if cur else None, g)
    if not reapply:
        require_tier(ctx["chain"], env["device"], widens)
    return {"body": g, "reapply": reapply, "widens": widens, "hash": sha256b64(env["signed"])}


# ---- the host's acknowledgement (§3.3)

def verify_grant_ack(data: bytes, ctx):
    def resolve_key(signer, t, body):
        if t != "sb.grant-ack.v1":
            refuse("bad_form", "another type")
        body_validator("grant-ack")(body)
        if signer["kind"] != "host" or signer["id"] != ctx["cert"]["body"]["host"] or body["host"] != signer["id"]:
            refuse("bad_signature")
        return ctx["cert"]["sign_raw"]

    env = open_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})
    if env["body"]["gen"] > ctx["current_gen"]:
        refuse("stale_generation", "an ack ahead of the grant")
    return env["body"]


# ---- person-signed host operations (§3.4)

WIDENING_OPS = {"resume", "delete"}


def verify_host_op(data: bytes, ctx):
    """ctx: { aud, fleet, chain, host, current_gen, now, seen_op(op_id) -> bool, check_auth_time? }."""
    env = open_by_device(data, ctx, "sb.host-op.v1", "host-op")
    o = env["body"]
    if o["host"] != ctx["host"]:
        refuse("not_granted", "another host")
    if o["gen"] != ctx["current_gen"]:
        refuse("stale_generation")
    if o["not_after_ms"] - o["at_ms"] > TEN_MIN or o["not_after_ms"] <= o["at_ms"]:
        refuse("bad_form", "an op lives at most 10 minutes")
    if ctx["now"] < o["at_ms"] - 5 * 60_000 or ctx["now"] >= o["not_after_ms"]:
        refuse("grant_expired")
    if o["op"] in WIDENING_OPS and ctx.get("check_auth_time"):
        fresh_auth(ctx, {"auth_time_ms": ctx["session_auth_time_ms"]})
    if ctx["seen_op"](o["op_id"]):
        refuse("replay", "this op_id has run")
    require_tier(ctx["chain"], env["device"], o["op"] in WIDENING_OPS)
    return o


# ---- revocations (§3.5): obeyed even when their signer has since been removed

def verify_revocation(data: bytes, ctx):
    return open_by_device(data, ctx, "sb.revocation.v1", "revocation", allow_removed=True)["body"]


# ---- typed approvals (§4)

def verify_approval(data: bytes, ctx):
    """ctx: { aud, fleet, chain, now, expect: { kind, subject, requester }, current: { gen, life } | None, used(a) }."""
    env = open_by_device(data, ctx, "sb.approval.v1", "approval")
    a = env["body"]
    if a["kind"] == "host-pair":
        fresh_auth(ctx, a)
    if a["subject_hash"] != sha256b64(enc(canon_text(a["subject"]))):
        refuse("approval_mismatch", "the subject's hash")
    want = ctx["expect"]
    if a["kind"] != want["kind"] or canon_text(a["requester"]) != canon_text(want["requester"]) or a["subject_hash"] != sha256b64(enc(canon_text(want["subject"]))):
        refuse("approval_mismatch")
    if a["not_after_ms"] - a["at_ms"] > TEN_MIN or a["not_after_ms"] <= a["at_ms"]:
        refuse("bad_form", "an approval lives at most 10 minutes")
    if ctx["now"] < a["at_ms"] - 5 * 60_000 or ctx["now"] >= a["not_after_ms"]:
        refuse("approval_stale", "expired")
    cur = ctx.get("current")
    if "host" in a["requester"] and (not cur or a.get("gen") != cur.get("gen") or a.get("life") != cur.get("life")):
        refuse("approval_stale")
    if ctx["used"](a["approval"]):
        refuse("approval_used")
    require_tier(ctx["chain"], env["device"], True)  # (every approval counts as widening under the native policy)
    return a


def preimage_hash(preimage) -> str:
    """The hash a question's preimage must produce for its subject (§4)."""
    return sha256b64(enc(canon_text(preimage, 640 * 1024)))


# ---- moving an agent to another host (r2.4 §3.7)

def verify_agent_transfer(data: bytes, ctx):
    """§3.7.3 check 2 on the new host: form, signer at chain_seq and the head, tier. No window or freshness check."""
    env = open_by_device(data, ctx, "sb.agent-transfer.v1", "agent-transfer")
    require_tier(ctx["chain"], env["device"], True)
    return {"body": env["body"], "hash": sha256b64(env["signed"])}


REPEATED = ("fleet", "aud", "agent", "from_host", "to_host", "to_host_key", "gen", "nonce")


def verify_transfer_receipt(pair, ctx):
    """§3.7.3 checks 1-3: the receipt under the service key in force at its chain_seq, the transfer, and their match."""
    def resolve_key(signer, t, body):
        if t != "sb.agent-transfer-receipt.v1":
            refuse("bad_form", "another type")
        body_validator("agent-transfer-receipt")(body)
        return service_key_at(ctx["chain"], signer, body.get("chain_seq"))

    receipt = open_envelope(pair["receipt"], {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})
    transfer = verify_agent_transfer(pair["transfer"], ctx)
    r, t = receipt["body"], transfer["body"]
    if r["transfer"] != transfer["hash"]:
        refuse("bad_form", "the receipt names another transfer")
    for k in REPEATED:
        if r[k] != t[k]:
            refuse("bad_form", f"the receipt's {k} isn't the transfer's")
    return {"transfer": t, "receipt": r, "transfer_hash": transfer["hash"]}


def check_transfer_for_host(pair, host):
    """§3.7.3 checks 4-6 over the host's records (see lib/fleet/core/verify.mjs). Returns {"first": bool}."""
    t = pair["transfer"]
    if t["to_host"] != host["id"] or t["to_host_key"] != host["fingerprint"]:
        refuse("not_granted", "a transfer to another host")
    g = host["grant_hash_at"](t["gen"])
    if g is None or g != t["grant"]:
        refuse("not_granted", "a grant this host didn't accept at that generation")
    if not host["grant_lists_agent"](t["gen"], t["agent"]):
        refuse("not_granted", "that grant doesn't list the agent")
    since, cur = host["listed_since"](t["agent"]), host["entry_gen"](t["agent"])
    if since is None or cur is None:
        refuse("not_granted", "the agent isn't in this host's current grant")
    if since > t["gen"] or cur < t["gen"]:
        refuse("stale_generation", "the agent hasn't been listed since that generation")
    accepted = host["accepted_transfer"](t["agent"])
    if accepted is not None:
        if accepted["transfer"] == pair["transfer_hash"] and accepted["gen"] == t["gen"] and accepted["nonce"] == t["nonce"]:
            return {"first": False}
        if t["gen"] <= accepted["gen"]:
            refuse("stale_generation", "not above the transfer this host accepted")
    seen = host["nonce_seen"](t["nonce"])
    if seen is not None and seen != pair["transfer_hash"]:
        refuse("replay", "this nonce named another transfer here")
    return {"first": True}


# ---- the old host's fence acknowledgement (r2.4 §3.7.4)

def verify_fence_ack(data: bytes, ctx):
    """§3.7.4, the envelope's check (see lib/fleet/core/verify.mjs). ctx: { aud, fleet, cert }."""
    def resolve_key(signer, t, body):
        if t != "sb.agent-fence-ack.v1":
            refuse("bad_form", "another type")
        body_validator("agent-fence-ack")(body)
        cert = ctx["cert"]
        if signer["kind"] != "host" or signer["id"] != cert["body"]["host"] or body["host"] != signer["id"]:
            refuse("bad_signature")
        if signer["key"] != key_id("ed25519", cert["sign_raw"]):
            refuse("bad_signature", "not the certified host key")
        return cert["sign_raw"]

    env = open_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})
    return {"body": env["body"], "hash": sha256b64(env["signed"])}


# ---- execution-lease renewal (r2.5 §3.8)

def verify_lease_request(data: bytes, ctx):
    """§3.8.1, the service's check: form, fleet, aud and the certified host key's signature. ctx: { aud, fleet, cert }."""
    def resolve_key(signer, t, body):
        if t != "sb.lease-request.v1":
            refuse("bad_form", "another type")
        body_validator("lease-request")(body)
        cert = ctx["cert"]
        if signer["kind"] != "host" or signer["id"] != cert["body"]["host"] or body["host"] != signer["id"]:
            refuse("bad_signature")
        if signer["key"] != key_id("ed25519", cert["sign_raw"]):
            refuse("bad_signature", "not the certified host key")
        return cert["sign_raw"]

    env = open_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})
    return {"body": env["body"], "hash": sha256b64(env["signed"])}


ECHOED = ("request", "agent", "gen", "nonce", "boot_id")


def verify_execution_lease(data: bytes, ctx):
    """§3.8.2, the host's check (see lib/fleet/core/verify.mjs). ctx: { aud, fleet, chain, host, host_key, outstanding }."""
    def resolve_key(signer, t, body):
        if t != "sb.execution-lease.v1":
            refuse("bad_form", "another type")
        body_validator("execution-lease")(body)
        return lease_key_at(ctx["chain"], signer, body.get("chain_seq"))

    env = open_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})
    lease, o = env["body"], ctx.get("outstanding")
    if lease["host"] != ctx["host"] or lease["host_key"] != ctx["host_key"]:
        refuse("not_granted", "a lease for another host")
    if not o:
        refuse("not_granted", "no request outstanding")
    for k in ECHOED:
        if lease[k] != o[k]:
            refuse("not_granted", f"the lease's {k} isn't the outstanding request's")
    return {"body": lease, "hash": sha256b64(env["signed"])}


# ---- backup repo statements (pod-e2e-backup.md K1, K2; verify.mjs)

def _repo_window(b, now):
    if b["not_after_ms"] <= b["at_ms"] or b["not_after_ms"] - b["at_ms"] > TEN_MIN:
        refuse("bad_form", "a repo statement lives at most 10 minutes")
    if now < b["at_ms"] - 5 * 60_000 or now >= b["not_after_ms"]:
        refuse("grant_expired")


def verify_repo_key(data: bytes, key: bytes, ctx):
    """A host checks a device's sb.repo-key.v1 and the key beside it. ctx: { aud, fleet, chain, host, now }."""
    env = open_by_device(data, ctx, "sb.repo-key.v1", "repo-key")
    b = env["body"]
    if b["host"] != ctx["host"]:
        refuse("not_granted", "a key released to another host")
    _repo_window(b, ctx["now"])
    if check_repo_key(ctx["chain"], b["project"], b["machine"], b) != "bound":
        refuse("not_granted", "the chain names no repo for this machine")
    if repo_key_fp(ctx["fleet"], b["project"], b["machine"], key) != b["key_fp"]:
        refuse("not_granted", "not the key the release names")
    return b


def verify_repo_offer(data: bytes, key: bytes, ctx):
    """A device checks a host's sb.repo-offer.v1 and the key beside it. ctx: { aud, fleet, chain, cert, project, machine, now }."""
    def resolve_key(signer, t, body):
        if t != "sb.repo-offer.v1":
            refuse("bad_form", "another type")
        body_validator("repo-offer")(body)
        if signer["kind"] != "host" or signer["id"] != ctx["cert"]["body"]["host"] or body["host"] != signer["id"]:
            refuse("bad_signature")
        if signer["key"] != key_id("ed25519", ctx["cert"]["sign_raw"]):
            refuse("bad_signature", "not the certified host key")
        return ctx["cert"]["sign_raw"]

    env = open_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})
    b = env["body"]
    if b["project"] != ctx["project"] or b["machine"] != ctx["machine"]:
        refuse("not_granted", "an offer for another machine")
    _repo_window(b, ctx["now"])
    if repo_key_fp(ctx["fleet"], b["project"], b["machine"], key) != b["key_fp"]:
        refuse("not_granted", "not the key the offer names")
    return {"body": b, "bound": check_repo_key(ctx["chain"], b["project"], b["machine"], b) == "bound"}
