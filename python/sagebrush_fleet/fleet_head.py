"""The Worker's freshness receipt, sb.fleet-head.v1, and the host's freshness timer (lib/fleet/core/fleet-head.mjs).

A receipt proves a poll was answered live (its nonce, its short life), not that the head is the latest. The timer
runs on a monotonic clock: 5 minutes after the last verified success, no new admissions and live channels suspend.
"""

from __future__ import annotations

import math

from .chain import service_key_at
from .core import FleetError, refuse, verify_strict
from .envelope import body_validator, open_envelope, parse_envelope

FLEET_HEAD_TYPE = "sb.fleet-head.v1"
RECEIPT_LIFE_MS = 60_000
RECEIPT_SKEW_MS = 30_000
RECEIPT_AGE_MS = 90_000
FRESHNESS_DEADLINE_MS = 5 * 60_000
FRESHNESS_CONTROL_EVENTS = ("poll-ok-equal", "poll-ok-ahead-verified", "push")
PIN_KEYS = ("chain_seq", "head_hash", "grant_gen", "grant_digest")


def _order(known_n, known_h, n, h, code):
    a = -1 if known_n is None else known_n
    b = -1 if n is None else n
    if b < a:
        return "lower"
    if b > a:
        return "higher"
    if h != known_h:
        refuse(code, "the same height, another identity")
    return "equal"


def _clock_rule(b, now):
    if not isinstance(now, int) or isinstance(now, bool):
        raise TypeError("a receipt is checked against the wall clock (ctx now)")
    life = b["expires_at_ms"] - b["issued_at_ms"]
    if not (0 < life <= RECEIPT_LIFE_MS):
        refuse("bad_form", "a receipt lives more than 0 and at most 60 s")
    if b["issued_at_ms"] > now + RECEIPT_SKEW_MS or now > b["expires_at_ms"] + RECEIPT_SKEW_MS or now - b["issued_at_ms"] > RECEIPT_AGE_MS:
        refuse("clock_skew", "outside the receipt's window")


def verify_fleet_head(data: bytes, ctx):
    """ctx: { aud, fleet, chain, host, nonce, nonce_seen(nonce), now, known: { chain_seq, head_hash, grant_gen,
    grant_digest } }. The same checks, in the same order, as verifyFleetHead."""
    chain = ctx["chain"]
    p = parse_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"]})
    b, signer = p.env["body"], p.env["signer"]
    if p.env["type"] != FLEET_HEAD_TYPE:
        refuse("bad_form", "another type")
    body_validator("fleet-head")(b)
    key_checked = False
    if b["chain_seq"] <= chain.seq:
        if not verify_strict(service_key_at(chain, signer, b["chain_seq"]), p.signed, p.sig):
            refuse("bad_signature")
        key_checked = True
    else:
        if signer["kind"] != "service":
            refuse("bad_signature")
        try:
            key_checked = verify_strict(service_key_at(chain, signer, chain.seq), p.signed, p.sig)
        except FleetError:
            pass
    if b["host"] != ctx["host"]:
        refuse("not_granted", "a receipt for another host")
    if b["nonce"] != ctx["nonce"]:
        refuse("replay", "not the nonce this host just sent")
    if ctx["nonce_seen"](b["nonce"]):
        refuse("replay", "this nonce was answered before")
    _clock_rule(b, ctx["now"])
    if (b["grant_gen"] is None) != (b["grant_digest"] is None):
        refuse("bad_form", "grant_gen and grant_digest are both null or both set")
    k = ctx["known"]
    c = _order(k["chain_seq"], k["head_hash"], b["chain_seq"], b["head_hash"], "chain_fork")
    g = _order(k["grant_gen"], k["grant_digest"], b["grant_gen"], b["grant_digest"], "stale_generation")
    if c == "lower":
        refuse("chain_fork", "a head below this host's pin")
    if g == "lower":
        refuse("stale_generation", "a grant below this host's pin")
    ahead = {"chain": c == "higher", "grant": g == "higher"}
    return {"status": "ahead" if ahead["chain"] or ahead["grant"] else "equal", "ahead": ahead, "key_checked": key_checked, "nonce": b["nonce"],
            **{x: b[x] for x in PIN_KEYS}}


def finalize_fleet_head(data: bytes, chain, ctx):
    """The second phase of an "ahead" receipt (finalizeFleetHead): the original bytes re-opened with the service key in
    force at the receipt's seq on the fetched chain, and its heads required to be the fetched ones. ctx: { aud, fleet,
    host, nonce, nonce_seen(nonce), now, grant: { gen, digest } | None }. Freshness is re-checked here: the nonce is
    unconsumed and the clock rule holds at now."""
    def resolve_key(signer, t, body):
        if t != FLEET_HEAD_TYPE:
            refuse("bad_form", "another type")
        body_validator("fleet-head")(body)
        return service_key_at(chain, signer, body["chain_seq"])

    b = open_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})["body"]
    if b["host"] != ctx["host"]:
        refuse("not_granted", "a receipt for another host")
    if b["nonce"] != ctx["nonce"]:
        refuse("replay", "not the nonce this host sent")
    if ctx["nonce_seen"](b["nonce"]):
        refuse("replay", "this nonce was consumed during the fetch")
    _clock_rule(b, ctx.get("now"))
    if b["chain_seq"] > chain.seq:
        refuse("device_unknown", "past the fetched head")
    if chain.hashes[b["chain_seq"]] != b["head_hash"]:
        refuse("chain_fork", "not the fetched chain's head at that seq")
    g = ctx.get("grant") or {"gen": None, "digest": None}
    if b["grant_gen"] != g["gen"] or b["grant_digest"] != g["digest"]:
        refuse("stale_generation", "not the fetched grant")
    return {"status": "ahead", "finalized": True, "finalized_at_ms": ctx["now"], "nonce": b["nonce"], **{x: b[x] for x in PIN_KEYS},
            "pins": {"chain_seq": chain.seq, "head_hash": chain.head, "grant_gen": g["gen"], "grant_digest": g["digest"]}}


def _pins(p):
    return {x: p[x] for x in PIN_KEYS}


def _compare(known, p):
    def one(a, ah, b, bh):
        x = -1 if a is None else a
        y = -1 if b is None else b
        return -1 if y < x else 1 if y > x else 0 if ah == bh else math.nan

    return (one(known["chain_seq"], known["head_hash"], p["chain_seq"], p["head_hash"]),
            one(known["grant_gen"], known["grant_digest"], p["grant_gen"], p["grant_digest"]))


def _equal(c):
    return c[0] == 0 and c[1] == 0


def _not_lower(c):
    return c[0] >= 0 and c[1] >= 0  # (False for NaN)


def _forward(c):
    return _not_lower(c) and (c[0] > 0 or c[1] > 0)


def fresh_init(pins):
    """At boot: suspended until the first verified success."""
    return {"pins": _pins(pins), "last_ok": None, "pending": None}


def freshness(state, event, mono):
    """(state, event, mono) -> { admit, live, state, fetch }, as freshness() in fleet-head.mjs."""
    s, fetch, ok = dict(state), False, False
    kind = (event or {}).get("kind")

    def pending_receipt(r):
        return s["pending"] is not None and r is not None and r.get("nonce") == s["pending"]

    if kind == "poll-sent":
        s["pending"] = event["nonce"]
    elif kind == "poll-ok-equal":
        r = event.get("receipt")
        if pending_receipt(r) and r["status"] == "equal" and _equal(_compare(s["pins"], r)):
            ok = True
    elif kind == "poll-ok-ahead-verified":
        r = event.get("receipt")
        if pending_receipt(r) and r["status"] == "ahead" and r.get("finalized") is True and isinstance(r.get("finalized_at_ms"), int) and r.get("pins") \
                and _forward(_compare(s["pins"], r["pins"])) and _not_lower(_compare(r, r["pins"])):
            s["pins"] = _pins(r["pins"])
            ok = True
    elif kind == "poll-invalid":
        pass
    elif kind == "peer-claim":
        c = _compare(s["pins"], event["claim"])
        fetch = not (c[0] <= 0 and c[1] <= 0)
    elif kind == "push":
        if _forward(_compare(s["pins"], event["pins"])):
            s["pins"] = _pins(event["pins"])
            ok = True
    else:
        refuse("bad_form", "an unknown freshness event")
    if ok:
        s["last_ok"] = mono
        if kind != "push":
            s["pending"] = None
    admit = s["last_ok"] is not None and mono >= s["last_ok"] and mono - s["last_ok"] < FRESHNESS_DEADLINE_MS
    return {"admit": admit, "live": "run" if admit else "suspend", "state": s, "fetch": fetch}
