"""The person's device chain (lib/fleet/core/chain.mjs; r2.3 §2, §1.7), verified entry by entry. State in, state out."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from .core import FleetError, b64, check_public_key, concat, is_id, key_id, refuse, sha256, sha256b64, unb64, verify_strict
from .envelope import body_validator, open_envelope, parse_envelope, schemas

RANK = {"browser": 1, "native": 2}
# (a signed write's sign-in: at most 15 minutes old and at most the 5-minute clock skew ahead, as lib/fleet/core's
#  AUTH_MAX_AGE_MS and AUTH_SKEW_MS)
AUTH_MAX_AGE_MS = 15 * 60_000
AUTH_SKEW_MS = 5 * 60_000
DAY = 24 * 3600_000
# (each purpose's one alg, device-binding-and-browser-channel-d1.md §2: an e2e-kem key is X25519, so it never signs)
PURPOSE_ALG = {"channel-sign": "ed25519", "e2e-sign": "ed25519", "e2e-kem": "x25519"}
SAFE = 2**53 - 1
# (a name a newer client's op, device tier or key purpose could have; the rule for adding one is in chain.mjs, at its WORD)
WORD = re.compile(r"[a-z][a-z0-9-]{0,31}")


def _safe_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and abs(v) <= SAFE


@dataclass(frozen=True)
class Device:
    id: str
    raw: bytes
    key_id: str
    tier: str
    name: object
    added: int
    removed: int | None


@dataclass(frozen=True)
class Recovery:
    raw: bytes
    key_id: str


@dataclass(frozen=True)
class ServiceKey:
    id: str
    raw: bytes
    key_id: str
    seq: int


@dataclass(frozen=True)
class BoundKey:
    purpose: str
    alg: str
    raw: bytes
    key_id: str


@dataclass(frozen=True)
class Binding:
    device: str
    account: str | None
    bound: tuple
    at_ms: int
    not_after_ms: int
    seq_added: int
    seq_ended: int | None
    supersedes: str | None
    request: str


@dataclass(frozen=True)
class ChainState:
    fleet: str
    aud: str
    seq: int
    head: str
    devices: dict = field(default_factory=dict)
    recovery: Recovery | None = None
    service_keys: tuple = ()
    policy: dict = field(default_factory=lambda: {"require_native_for_widening": False})
    hashes: tuple = ()
    lease_keys: tuple = ()  # (r2.5 §1.7a)
    # (device-binding-and-browser-channel-d1.md §2: every binding by id, and every raw key ever bound, base64url, to
    # (binding id, purpose) of the latest binding to bind it)
    bindings: dict = field(default_factory=dict)
    bound_keys: dict = field(default_factory=dict)
    # (pod-e2e-backup.md K1: each machine's one live backup repo binding, by "<project>/<machine>")
    repos: dict = field(default_factory=dict)


@dataclass(frozen=True)
class RepoBinding:
    repo_id: str
    key_fp: str
    seq: int


def raw_key(k) -> bytes:
    return check_public_key(unb64(k["key"], 32))


def tier_of(state: ChainState, signer) -> str:
    return "native" if signer["kind"] == "recovery" else state.devices[signer["id"]].tier


def _check_body(body):
    """None when this version knows all of the body, else what only a newer client writes: "an op", or on a known op "a
    field", "a device tier" or "a key purpose" (the rest checked on a copy with a known one in its place, then dropped)."""
    fields = {s["properties"]["op"]["const"]: set(s["properties"]) for s in schemas().fleet["$defs"]["device-chain"]["oneOf"]}
    op = body.get("op")
    if not isinstance(op, str) or op not in fields:
        if not isinstance(op, str) or not WORD.fullmatch(op):
            refuse("bad_form", "not an op")
        body_validator("count")(body.get("seq"))
        if not isinstance(body.get("prev"), str):
            refuse("bad_form", "no prev")
        body_validator("ms")(body.get("at_ms"))
        body_validator("ms")(body.get("auth_time_ms"))
        return "an op"
    used = set().union(*fields.values())  # (another op's field is misplaced here, not new: the schema refuses it)
    part = {k: v for k, v in body.items() if k in used}
    newer = "a field" if len(part) < len(body) else None

    def is_new(v, known):
        return isinstance(v, str) and WORD.fullmatch(v) is not None and v not in known

    dev = part.get("device")
    if isinstance(dev, dict) and is_new(dev.get("tier"), RANK):
        part["device"] = {**dev, "tier": "browser"}
        newer = "a device tier"
    if isinstance(part.get("bound"), list):
        new = [isinstance(k, dict) and is_new(k.get("purpose"), PURPOSE_ALG) for k in part["bound"]]
        part["bound"] = [{**k, "purpose": "channel-sign"} if n else k for k, n in zip(part["bound"], new)]
        if any(new):
            newer = "a key purpose"
    body_validator("device-chain")(part)
    return newer


def apply(state: ChainState | None, data: bytes, ctx):
    """One entry's bytes against `state` (None before genesis). ctx: { aud, fleet, now?, check_auth_time? }."""
    if state is not None and state.aud != ctx["aud"]:
        refuse("bad_audience", "not this chain's audience")
    if state is not None and state.fleet != ctx["fleet"]:
        refuse("bad_form", "not this chain's fleet")

    def resolve_key(signer, type_, body):
        if type_ != "sb.device-chain.v1":
            refuse("bad_form", "not a chain entry")
        if state is None:
            dev = body.get("device")
            if body.get("op") != "genesis" or signer["kind"] != "device" or not isinstance(dev, dict) or signer["id"] != dev.get("id"):
                refuse("bad_form", "a chain starts with genesis")
            _check_body(body)
            raw = raw_key(dev)
            if key_id("ed25519", raw) != signer["key"]:
                refuse("bad_signature")
            return raw
        if signer["kind"] == "recovery":
            if signer["id"] != state.fleet or signer["key"] != state.recovery.key_id:
                refuse("recovery_key_mismatch")
            return state.recovery.raw
        if signer["kind"] != "device":
            refuse("bad_signature")
        d = state.devices.get(signer["id"])
        if d is None or d.removed is not None or d.key_id != signer["key"]:
            refuse("device_unknown")
        return d.raw

    env = open_envelope(data, {"aud": ctx["aud"], "fleet": ctx["fleet"], "resolve_key": resolve_key})
    body, signer = env["body"], env["signer"]
    newer = _check_body(body)
    if ctx.get("check_auth_time"):
        now = ctx["now"]
        if not (now - body["auth_time_ms"] <= AUTH_MAX_AGE_MS and body["auth_time_ms"] <= now + AUTH_SKEW_MS):
            refuse("stale_auth")

    seq = state.seq + 1 if state is not None else 0
    if state is not None and body["op"] == "genesis":
        refuse("bad_form", "one genesis")
    if body.get("seq") != seq or not _safe_int(body.get("seq")) or body.get("prev") != (state.head if state is not None else ""):
        refuse("chain_fork", "not the next entry")
    if newer and newer != "an op":
        # (a known op's signer kind, and an add's second signature, hold whatever else the entry carries)
        if (body["op"] == "recover") != (signer["kind"] == "recovery"):
            refuse("recovery_key_mismatch" if body["op"] == "recover" else "device_unknown")
        if body["op"] == "add" and not verify_strict(raw_key(body["device"]), env["signed"], env["sig2"]):
            refuse("bad_signature", "the new device's countersignature")
    if newer:
        refuse("unsupported_op", f"{newer} this version doesn't know: update Sagebrush")

    devices = dict(state.devices) if state is not None else {}
    recovery = state.recovery if state is not None else None
    service_keys = list(state.service_keys) if state is not None else []
    lease_keys = list(state.lease_keys) if state is not None else []
    policy = state.policy if state is not None else {"require_native_for_widening": False}
    bindings = dict(state.bindings) if state is not None else {}
    bound_keys = dict(state.bound_keys) if state is not None else {}
    repos = dict(state.repos) if state is not None else {}

    def enroll(dev):
        if dev["id"] in devices:
            refuse("bad_form", "a device id twice")  # (never reused, even after removal)
        raw = raw_key(dev)
        devices[dev["id"]] = Device(dev["id"], raw, key_id("ed25519", raw), dev["tier"], dev.get("name"), seq, None)

    def set_recovery(rk):
        nonlocal recovery
        raw = raw_key(rk)
        kid = key_id("ed25519", raw)
        if recovery is not None and recovery.key_id == kid:
            refuse("bad_form", "the same recovery key")
        recovery = Recovery(raw, kid)

    def pinned(k, what):
        # (a service or lease key: an id unique across both lists, and key material never shared between them, §1.7a)
        raw = raw_key(k)
        if not is_id(k.get("id")) or any(x.id == k["id"] for x in service_keys + lease_keys):
            refuse("bad_form", f"a {what} key id twice")
        other = lease_keys if what == "service" else service_keys
        if any(x.raw == raw for x in other):
            refuse("bad_form", f"a {what} key that is also a {'lease' if what == 'service' else 'service'} key")
        return ServiceKey(k["id"], raw, key_id("ed25519", raw), seq)

    def end_binding(bid):
        bindings[bid] = replace(bindings[bid], seq_ended=seq)

    def device_signer():
        if signer["kind"] != "device":
            refuse("device_unknown")

    def need_native():
        if tier_of(state, signer) != "native":
            refuse("device_tier")

    regrants = None
    op = body["op"]
    if op == "genesis":
        enroll(body["device"])
        set_recovery(body["recovery_key"])
    elif op == "add":
        device_signer()
        if RANK[tier_of(state, signer)] < RANK[body["device"]["tier"]]:
            refuse("device_tier")
        enroll(body["device"])
        if not verify_strict(devices[body["device"]["id"]].raw, env["signed"], env["sig2"]):
            refuse("bad_signature", "the new device's countersignature")
    elif op == "remove":
        device_signer()
        t = devices.get(body["remove"])
        if t is None or t.removed is not None:
            refuse("device_unknown")
        if body["remove"] == signer["id"]:
            refuse("bad_form", "a device can't remove itself")
        if RANK[tier_of(state, signer)] < RANK[t.tier]:
            refuse("device_tier")
        devices[t.id] = replace(t, removed=seq)
        for bid, b in list(bindings.items()):  # (removing a device ends every live binding of it)
            if b.device == t.id and b.seq_ended is None:
                end_binding(bid)
        regrants = body.get("regrants")
    elif op == "recover":
        if signer["kind"] != "recovery":
            refuse("recovery_key_mismatch")
        enroll(body["device"])
        set_recovery(body["recovery_key"])  # (the rotation in the same entry: the old key is spent at once)
    elif op == "rotate-recovery":
        device_signer()
        need_native()
        set_recovery(body["recovery_key"])
    elif op == "service-key":
        device_signer()
        service_keys.append(pinned(body["service_key"], "service"))
    elif op == "lease-key":
        # (r2.5 §1.7a, SEC's Q4: only a native device pins or rotates the lease key)
        device_signer()
        need_native()
        lease_keys.append(pinned(body["lease_key"], "lease"))
    elif op == "policy":
        device_signer()
        if not body["policy"]["require_native_for_widening"]:
            need_native()  # (on: any device; off: native only)
        policy = dict(body["policy"])
    elif op == "bind":
        # (device-binding-and-browser-channel-d1.md §2, the chain rules)
        device_signer()
        if body["device"] != signer["id"]:
            refuse("bad_form", "a device binds its own keys")
        if body["binding"] in bindings:
            refuse("bad_form", "a binding id twice")
        if any(b.request == body["request"] for b in bindings.values()):
            refuse("replay", "this binding request was bound before")
        if not (body["at_ms"] < body["not_after_ms"] <= body["at_ms"] + 30 * DAY):
            refuse("bad_form", "a binding lives at most 30 days after at_ms")
        account = body.get("account")
        old = None
        if "supersedes" in body:
            old = bindings.get(body["supersedes"])
            if old is None or old.seq_ended is not None or old.device != body["device"]:
                refuse("bad_form", "a renewal names a live binding of the same device")
        purposes, raws, bound = set(), set(), []
        for k in body["bound"]:
            if k["purpose"] in purposes:
                refuse("bad_form", "a purpose twice")
            purposes.add(k["purpose"])
            if k["alg"] != PURPOSE_ALG[k["purpose"]]:
                refuse("bad_form", "a bound key's alg isn't its purpose's")
            raw = unb64(k["key"], 32)
            if k["alg"] == "ed25519":
                check_public_key(raw)
            elif raw == bytes(32):
                refuse("bad_form", "an X25519 key of zero")
            r64 = b64(raw)
            if r64 in raws:
                refuse("bad_form", "one key twice in a binding")
            raws.add(r64)
            # (a key bound before comes back only in a renewal of the binding it was last bound in, for the same
            # purpose, device and account: never from an unbound binding or an older superseded one)
            prior = bound_keys.get(r64)
            if prior is not None:
                pb = bindings[prior[0]]
                if prior[1] != k["purpose"] or pb.device != body["device"]:
                    refuse("bad_form", "a key already bound for another purpose or device")
                if old is None or prior[0] != body.get("supersedes") or pb.account != account:
                    refuse("bad_form", "a key bound before is reused only by a renewal of its own binding, for the same account")
            bound.append(BoundKey(k["purpose"], k["alg"], raw, key_id(k["alg"], raw)))
        if bool(purposes & {"e2e-sign", "e2e-kem"}) != (account is not None):
            refuse("bad_form", "account exactly when an e2e purpose is bound")
        if old is not None:
            end_binding(body["supersedes"])
        bindings[body["binding"]] = Binding(body["device"], account, tuple(bound), body["at_ms"], body["not_after_ms"], seq, None,
                                            body.get("supersedes"), body["request"])
        for k in bound:
            bound_keys[b64(k.raw)] = (body["binding"], k.purpose)
    elif op == "unbind":
        device_signer()  # (any enrolled, non-removed device, at any tier: a narrowing, at once)
        b = bindings.get(body["binding"])
        if b is None or b.seq_ended is not None:
            refuse("bad_form", "an unbind names a live binding")
        end_binding(body["binding"])
    elif op == "repo":
        # (pod-e2e-backup.md K1: any live device; a binding is replaced only by naming the live binding's seq, which no
        #  other binding shares, where a key_fp can repeat)
        device_signer()
        at = _repo_key(body["project"], body["machine"])
        cur = repos.get(at)
        r = body.get("replaces")
        if (type(r) is not int or r != cur.seq) if cur is not None else ("replaces" in body):
            refuse("bad_form", "a repo binding replaces the live one, by its seq, or none")
        if cur is not None and cur.repo_id == body["repo_id"] and cur.key_fp == body["key_fp"]:
            refuse("bad_form", "the same repo binding again")
        repos[at] = RepoBinding(body["repo_id"], body["key_fp"], seq)
    else:
        refuse("bad_form", "an unknown op")

    head = sha256b64(env["signed"])
    hashes = (state.hashes if state is not None else ()) + (head,)
    nxt = ChainState(ctx["fleet"] if state is None else state.fleet, ctx["aud"] if state is None else state.aud, seq, head,
                     devices, recovery, tuple(service_keys), policy, hashes, tuple(lease_keys), bindings, bound_keys, repos)
    return nxt, {"op": op, "seq": seq, "signer": signer, "body": body, "regrants": regrants}


def replay(entries, ctx, pin=None) -> ChainState:
    """A whole chain from genesis; a pin ({fleet?, aud?, seq, hash}) must be on it, else chain_fork (§2.4), checked as soon
    as its seq is reached: so unsupported_op means the pin is on the chain shown."""
    if pin and (("fleet" in pin and pin["fleet"] != ctx["fleet"]) or ("aud" in pin and pin["aud"] != ctx["aud"])):
        refuse("chain_fork", "a pin of another chain")
    state = None
    for data in entries:
        try:
            state = apply(state, data, ctx)[0]
        except FleetError as e:
            if e.code == "unsupported_op" and pin and not _on_pin(state, pin):
                _pin_beyond(state, entries, ctx, pin)
            raise
        if pin and state.seq == pin["seq"] and not _on_pin(state, pin):
            refuse("chain_fork", "not the pinned chain")
    if state is None:
        refuse("bad_form", "an empty chain")
    if pin and not _on_pin(state, pin):
        refuse("chain_fork")
    return state


def _on_pin(state, pin) -> bool:
    return state is not None and 0 <= pin["seq"] <= state.seq and state.hashes[pin["seq"]] == pin["hash"]


def _pin_beyond(state, entries, ctx, pin):
    """Refuse a chain whose entry after `state` a newer client wrote, unless the pin, at that entry or later, is on it."""
    seq, head = (state.seq, state.head) if state is not None else (-1, "")
    for data in entries[seq + 1 : pin["seq"] + 1]:
        p = parse_envelope(data, ctx)
        if p.env["body"].get("prev") != head:
            refuse("chain_fork", "not the next entry")
        head = sha256b64(p.signed)
        seq += 1
    if seq != pin["seq"] or head != pin["hash"]:
        refuse("chain_fork", "not the pinned chain")


def device_key(state: ChainState, signer, chain_seq) -> Device:
    """The device behind a signature naming chain_seq: enrolled at chain_seq and still enrolled at the head (§2.3)."""
    if signer["kind"] != "device":
        refuse("bad_signature")
    if not _safe_int(chain_seq) or chain_seq < 0 or chain_seq > state.seq:
        refuse("device_unknown", "fetch the chain first")
    d = state.devices.get(signer["id"])
    if d is None or d.key_id != signer["key"] or d.added > chain_seq:
        refuse("device_unknown")
    if d.removed is not None:
        refuse("device_unknown" if d.removed <= chain_seq else "device_removed")
    return d


def require_tier(state: ChainState, device: Device, widening: bool):
    if widening and state.policy.get("require_native_for_widening") and device.tier != "native":
        refuse("device_tier")


def service_key_at(state: ChainState, signer, chain_seq) -> bytes:
    """The service key in force at chain_seq (§1.7): the latest service-key entry at or before it."""
    return _key_at(state, state.service_keys, "service", signer, chain_seq)


def lease_key_at(state: ChainState, signer, chain_seq) -> bytes:
    """The lease key in force at chain_seq (r2.5 §1.7a): the same rule over the lease-key entries alone."""
    return _key_at(state, state.lease_keys, "lease", signer, chain_seq)


def _key_at(state: ChainState, keys, kind, signer, chain_seq) -> bytes:
    if signer["kind"] != kind:
        refuse("bad_signature")
    if not _safe_int(chain_seq) or chain_seq < 0 or chain_seq > state.seq:
        refuse("device_unknown", "fetch the chain first")
    k = None
    for s in keys:
        if s.seq <= chain_seq:
            k = s
    if k is None or k.id != signer["id"] or k.key_id != signer["key"]:
        refuse("bad_signature")
    return k.raw


# ---- backup repo bindings (pod-e2e-backup.md K1; chain.mjs)

REPO_ID_PART = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _repo_key(project, machine) -> str:
    if not isinstance(project, str) or not REPO_ID_PART.fullmatch(project):
        refuse("bad_form", "a project id")
    if not isinstance(machine, str) or not REPO_ID_PART.fullmatch(machine):
        refuse("bad_form", "a machine id")
    return f"{project}/{machine}"


def repo_binding(state: ChainState, project, machine) -> RepoBinding | None:
    """The machine's live repo binding at this chain state, or None when the chain names none."""
    return state.repos.get(_repo_key(project, machine))


def repo_key_fp(fleet, project, machine, key) -> str:
    """SHA-256 over "sagebrush.fp.v1\\nrepo-key\\n" || fleet || "\\n" || project || "\\n" || machine || "\\n" || key."""
    if not is_id(fleet):
        refuse("bad_form", "a fleet id")
    _repo_key(project, machine)
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        refuse("bad_form", "a repo key is 32 bytes")
    return b64(sha256(concat("sagebrush.fp.v1\nrepo-key\n", fleet, "\n", project, "\n", machine, "\n", bytes(key))))


def check_repo_key(state: ChainState, project, machine, offer) -> str:
    """ "bound" when the offer is exactly the chain's binding, "unbound" when the chain names none; else not_granted."""
    b = repo_binding(state, project, machine)
    if b is None:
        return "unbound"
    if not isinstance(offer, dict) or offer.get("repo_id") != b.repo_id or offer.get("key_fp") != b.key_fp:
        refuse("not_granted", "not this machine's bound repo and key")
    return "bound"
