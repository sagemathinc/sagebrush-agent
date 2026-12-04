"""Rules the shared fixtures don't reach on their own, each with a control row that passes and a row that must be
refused. Variants of the fixtures' objects are re-signed with the fixtures' mock seeds (test-only signing: the verifier
itself never signs). Some checks are also made by a later step (cryptography's own Ed25519 checks, the schema's provider
enum, a capability's HPKE info); those are tested here directly on the function that states the rule.

Run from anywhere: python -I python/tests/test_rules.py -v
"""

import ast
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from sagebrush_fleet import (  # noqa: E402
    HOST_SCOPE_KEY, STREAMS_SLOT_SUFFIX, FleetError, allows_streams, apply_chain_entry, device_key, is_id, open_browser_session, open_cap, open_envelope, replay, verify_approval, verify_grant, verify_grant_ack,
    verify_host_cert, verify_host_op, verify_package, verify_revocation,
)
from sagebrush_fleet.hpke import derive_key_pair  # noqa: E402
from sagebrush_fleet.core import L, P, b64, canon_bytes, canon_text, canonical_point, parse_canonical, strict_shape, unb64, utf8  # noqa: E402
from sagebrush_fleet.sealed import _purpose_of  # noqa: E402
from sagebrush_fleet.envelope import parse_envelope, signed_bytes  # noqa: E402
from sagebrush_fleet.schema import compile_schema  # noqa: E402
from sagebrush_fleet.verify import narrows_only  # noqa: E402
from sagebrush_fleet.chain import RepoBinding, check_repo_key, repo_binding, repo_status  # noqa: E402

F = json.loads((ROOT / "test" / "fixtures" / "fleet-fixtures.json").read_text(encoding="utf-8"))
CTX = {"aud": F["aud"], "fleet": F["ids"]["fleet"]}
O = F["objects"]
SEEDS = {v["key_id"]: bytes.fromhex(v["seed"]) for v in F["keys"].values()}


def code(fn):
    try:
        fn()
        return "ok"
    except FleetError as e:
        return e.code


def enc(s):
    return s.encode("utf-8")


def sign(type_, signer, body, seed=None, **extra):
    """An envelope's bytes, signed with the mock seed behind signer.key (or `seed`)."""
    sk = Ed25519PrivateKey.from_private_bytes(seed or SEEDS[signer["key"]])
    return canon_bytes({"v": 1, "type": type_, "signer": signer, "body": body, "sig": b64(sk.sign(signed_bytes(type_, signer, body))), **extra})


def resign(text, edit):
    """A fixture envelope with its body edited, signed again by the same signer."""
    e = json.loads(text)
    body = copy.deepcopy(e["body"])
    edit(body)
    return sign(e["type"], e["signer"], body)


def device_signer(name):
    k = F["keys"][name]
    dev = next(d for d in CHAIN.devices.values() if d.key_id == k["key_id"])
    return {"kind": "device", "id": dev.id, "alg": "ed25519", "key": k["key_id"]}


def fresh_key(n):
    """A test-only Ed25519 public key (not a fixture key), as { alg, key }."""
    raw = Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"alg": "ed25519", "key": b64(raw)}


CHAIN = replay([enc(x) for x in O["chain"]], CTX)


def device_signer_at(state, name):
    k = F["keys"][name]
    dev = next(d for d in state.devices.values() if d.key_id == k["key_id"])
    return {"kind": "device", "id": dev.id, "alg": "ed25519", "key": k["key_id"]}


def next_entry(state, signer, body):
    base = {"at_ms": F["now_ms"], "aud": CTX["aud"], "auth_time_ms": F["now_ms"], "fleet": CTX["fleet"], "seq": state.seq + 1, "prev": state.head}
    return sign("sb.device-chain.v1", signer, {**base, **body})


class Ed25519Shape(unittest.TestCase):
    """The strict rules, on the shape check that states them (the library repeats some of them)."""

    def test_signatures(self):
        c = next(x for x in F["ed25519"] if x["expect"] is True)
        raw, sig = unb64(c["public"], 32), unb64(c["sig"], 64)
        self.assertTrue(strict_shape(raw, sig), "control")
        s = int.from_bytes(sig[32:], "little")
        self.assertFalse(strict_shape(raw, sig[:32] + (s + L).to_bytes(32, "little")), "S + L")
        self.assertFalse(strict_shape(raw, P.to_bytes(32, "little") + sig[32:]), "an R with y = p")

    def test_points(self):
        self.assertTrue(canonical_point((P - 2).to_bytes(32, "little")))
        self.assertFalse(canonical_point(P.to_bytes(32, "little")), "y = p")
        self.assertFalse(canonical_point((P + 1).to_bytes(32, "little")), "y = p + 1")
        one = bytearray((1).to_bytes(32, "little"))
        self.assertTrue(canonical_point(bytes(one)))
        one[31] |= 0x80
        self.assertFalse(canonical_point(bytes(one)), "y = 1 with the sign bit")


class Canon(unittest.TestCase):
    def test_depth(self):
        self.assertEqual(code(lambda: parse_canonical(b"[" * 32 + b"]" * 32)), "ok", "32 deep")
        self.assertEqual(code(lambda: parse_canonical(b"[" * 33 + b"]" * 33)), "bad_form", "33 deep")

    def test_signed_max(self):
        # (the reference verifier's bound is the JS side's: canonical.mjs SIGNED_MAX = STORE_VALUE_MAX / 2, every type)
        from sagebrush_fleet.core import SIGNED_MAX, STORE_VALUE_MAX
        self.assertEqual((SIGNED_MAX, STORE_VALUE_MAX), (1_000_000, 2_000_000))
        at = b'{"a":"' + b"x" * (SIGNED_MAX - 8) + b'"}'
        self.assertEqual(len(at), SIGNED_MAX)
        self.assertEqual(code(lambda: parse_canonical(at)), "ok", "exactly SIGNED_MAX")
        over = b'{"a":"' + b"x" * (SIGNED_MAX - 7) + b'"}'
        self.assertEqual(code(lambda: parse_canonical(over)), "limit", "one byte more")
        # (and well past the old 64 KiB, which the JS side now signs and serves)
        self.assertEqual(code(lambda: parse_canonical(b'{"a":"' + b"x" * (64 * 1024) + b'"}')), "ok", "past 64 KiB")

    def test_size(self):
        v = {"a": "x" * 40}
        n = len(canon_text(v).encode())
        self.assertEqual(code(lambda: canon_text(v, n)), "ok", "at the bound")
        self.assertEqual(code(lambda: canon_text(v, n - 1)), "limit", "one past it")


    def test_utf8(self):
        self.assertEqual(code(lambda: utf8(b"{}")), "ok")
        self.assertEqual(code(lambda: utf8(b"\xef\xbb\xbf{}")), "bad_form", "a byte-order mark")
        self.assertEqual(code(lambda: utf8(b"\xc0\xaf")), "bad_form", "an overlong encoding")


class Purposes(unittest.TestCase):
    def test_purpose_of_its_provider(self):
        self.assertEqual(code(lambda: _purpose_of("codex", "codex-access-token")), "ok")
        self.assertEqual(code(lambda: _purpose_of("claude", "codex-access-token")), "bad_form", "a codex purpose under another provider")
        self.assertEqual(code(lambda: _purpose_of("codex", "claude-setup-token")), "bad_form", "no Claude purpose")


class Envelopes(unittest.TestCase):
    def test_sig2_only_on_add(self):
        add = json.loads(O["chain"][2])
        self.assertEqual(add["body"]["op"], "add")
        other = json.loads(O["chain"][3])
        with_sig2 = canon_bytes({**other, "sig2": other["sig"]})
        self.assertEqual(code(lambda: parse_envelope(enc(O["chain"][3]), CTX)), "ok", "control")
        self.assertEqual(code(lambda: parse_envelope(with_sig2, CTX)), "bad_form", "sig2 on a service-key entry")

    def test_signer_kind(self):
        e = json.loads(O["host_ops"][0]["bytes"])
        e["signer"]["kind"] = "host"
        self.assertEqual(code(lambda: parse_envelope(canon_bytes(e), CTX)), "bad_signature", "a host-op signed by a host")

    def test_malformed_signer_kind(self):
        """through the public open: a list or object as signer.kind is bad_form, as in JavaScript (never a TypeError)"""
        e = json.loads(O["host_ops"][0]["bytes"])
        resolve = lambda s, t, b: device_key(CHAIN, s, b.get("chain_seq")).raw  # noqa: E731
        self.assertEqual(code(lambda: open_envelope(enc(O["host_ops"][0]["bytes"]), {**CTX, "resolve_key": resolve})), "ok", "control")
        for kind in ([], {}, ["device"], {"device": 1}, None, 1, True):
            with self.subTest(kind=kind):
                e["signer"]["kind"] = kind
                self.assertEqual(code(lambda: open_envelope(canon_bytes(e), {**CTX, "resolve_key": resolve})), "bad_form")

    def test_fleet(self):
        other = {**CTX, "fleet": F["ids"]["host"]}
        self.assertEqual(code(lambda: parse_envelope(enc(O["host_ops"][0]["bytes"]), other)), "bad_form", "another fleet")


class Chain(unittest.TestCase):
    def test_prev(self):
        native = device_signer("device-native")
        good = next_entry(CHAIN, native, {"op": "rotate-recovery", "recovery_key": fresh_key(7)})
        self.assertEqual(code(lambda: apply_chain_entry(CHAIN, good, CTX)), "ok", "control")
        bad = json.loads(good)
        bad["body"]["prev"] = CHAIN.hashes[0]
        self.assertEqual(code(lambda: apply_chain_entry(CHAIN, sign(bad["type"], bad["signer"], bad["body"]), CTX)), "chain_fork")

    def test_same_recovery_key(self):
        native = device_signer("device-native")
        same = {"alg": "ed25519", "key": b64(CHAIN.recovery.raw)}
        self.assertEqual(code(lambda: apply_chain_entry(CHAIN, next_entry(CHAIN, native, {"op": "rotate-recovery", "recovery_key": same}), CTX)), "bad_form")

    def test_countersignature(self):
        e = json.loads(O["chain"][2])
        e["sig2"] = e["sig"]  # (the enrolling device's signature, not the new device's)
        st = replay([enc(x) for x in O["chain"][:2]], CTX)
        self.assertEqual(code(lambda: apply_chain_entry(st, enc(O["chain"][2]), CTX)), "ok", "control")
        self.assertEqual(code(lambda: apply_chain_entry(st, canon_bytes(e), CTX)), "bad_signature")

    def test_removed_device(self):
        native, native2 = device_signer("device-native"), device_signer("device-native-2")
        removal = next_entry(CHAIN, native, {"op": "remove", "remove": native2["id"], "regrants": []})
        st, _ = apply_chain_entry(CHAIN, removal, CTX)
        later = next_entry(st, native2, {"op": "rotate-recovery", "recovery_key": fresh_key(8)})
        self.assertEqual(code(lambda: apply_chain_entry(st, later, CTX)), "device_unknown", "a removed device signs")
        self.assertEqual(code(lambda: device_key(st, native2, 5)), "device_removed", "signed before its removal")
        self.assertEqual(code(lambda: device_key(st, native2, 6)), "device_unknown", "signed at its removal")

    def test_repo_end_and_never_reuse(self):
        # (pod-e2e-backup.md K1, repo-key-op.md: chain.mjs's rules for repo and repo-end, in the same order)
        native, native2 = device_signer("device-native"), device_signer("device-native-2")
        pr, m, m2 = "proj_7", "machine-a", "machine-b"
        rid = lambda i: f"{i:02x}" * 32  # noqa: E731
        fp = lambda i: b64(bytes([i]) * 32)  # noqa: E731
        st = CHAIN
        log = [enc(x) for x in O["chain"]]

        def repo(by, machine, r, k, replaces=None, project=pr):
            return next_entry(st, by, {"op": "repo", "project": project, "machine": machine, "repo_id": r, "key_fp": k, **({} if replaces is None else {"replaces": replaces})})

        def end(by, machine, r, project=pr):
            return next_entry(st, by, {"op": "repo-end", "project": project, "machine": machine, "repo_id": r})

        def push(e):
            nonlocal st
            st = apply_chain_entry(st, e, CTX)[0]
            log.append(e)

        def tried(e):
            return code(lambda: apply_chain_entry(st, e, CTX))

        self.assertEqual(repo_status(st, pr, m), "never", "an untouched slot")
        self.assertEqual(tried(end(native, m, rid(1))), "bad_form", "a repo-end of an empty slot")
        push(repo(native, m, rid(1), fp(1)))
        s1 = st.seq
        self.assertEqual(st.repos[f"{pr}/{m}"], RepoBinding(rid(1), fp(1), s1, None))
        self.assertEqual(st.repo_ids, frozenset({rid(1)}))
        push(repo(native2, m2, rid(2), fp(2)))
        self.assertEqual(tried(repo(native, m, rid(1), fp(1), s1)), "bad_form", "the same repo_id and key_fp")
        self.assertEqual(tried(repo(native, m, rid(2), fp(5), s1)), "bad_form", "another machine's repo_id")
        self.assertEqual(tried(repo(native, "machine-c", rid(1), fp(5))), "bad_form", "a live repo_id on a new machine")
        push(repo(native, m, rid(1), fp(3), s1))  # (a re-key)
        self.assertEqual(repo_status(st, pr, m), {"binding": {"repo_id": rid(1), "key_fp": fp(3), "seq": s1 + 2}})
        push(repo(native, m, rid(3), fp(4), s1 + 2))  # (a rotate)
        self.assertEqual(st.repos[f"{pr}/{m}"], RepoBinding(rid(3), fp(4), s1 + 3, None))
        self.assertEqual(st.repo_ids, frozenset({rid(1), rid(2), rid(3)}))
        self.assertEqual(tried(end(native, m, rid(1))), "bad_form", "a replaced repo_id")
        self.assertEqual(tried(end(native, m, rid(2))), "bad_form", "another machine's repo_id")
        self.assertEqual(tried(end(native, m, rid(3), "proj_8")), "bad_form", "the same machine in another project")
        # (a repo-end by a key that isn't a live device: the recovery key, a service key, a bound key, a removed device)
        e = json.loads(end(native, m, rid(3)).decode())
        rk, sk, bk = F["keys"]["recovery-2"], F["keys"]["service-1"], F["keys"]["bound-spare"]
        self.assertEqual(tried(sign("sb.device-chain.v1", {"kind": "recovery", "id": CTX["fleet"], "alg": "ed25519", "key": rk["key_id"]}, e["body"])), "device_unknown", "by the recovery key")
        self.assertEqual(tried(sign("sb.device-chain.v1", {"kind": "service", "id": F["ids"]["fleet"], "alg": "ed25519", "key": sk["key_id"]}, e["body"])), "bad_signature", "by a service key")
        self.assertEqual(tried(sign("sb.device-chain.v1", {"kind": "bound", "id": F["ids"]["fleet"], "alg": "ed25519", "key": bk["key_id"]}, e["body"])), "bad_signature", "by a bound key")
        # (a device's removal leaves the records live; the removed device signs no repo-end)
        push(next_entry(st, native, {"op": "remove", "remove": native2["id"], "regrants": []}))
        self.assertIsNone(st.repos[f"{pr}/{m2}"].seq_ended)
        self.assertEqual(check_repo_key(st, pr, m2, {"repo_id": rid(2), "key_fp": fp(2)}), "bound")
        self.assertEqual(tried(end(native2, m2, rid(2))), "device_unknown", "by a removed device")
        push(end(native, m, rid(3)))
        ended = st.seq
        self.assertEqual(st.repos[f"{pr}/{m}"], RepoBinding(rid(3), fp(4), s1 + 3, ended))
        self.assertEqual(repo_status(st, pr, m), "ended")
        self.assertIsNone(repo_binding(st, pr, m))
        self.assertEqual(code(lambda: check_repo_key(st, pr, m, None)), "not_granted", "an ended record: no fresh init")
        self.assertEqual(code(lambda: check_repo_key(st, pr, m, {"repo_id": rid(3), "key_fp": fp(4)})), "not_granted")
        self.assertEqual(tried(end(native, m, rid(3))), "bad_form", "an ended record")
        self.assertEqual(tried(repo(native, m, rid(9), fp(9), s1 + 3)), "bad_form", "replaces while the record is ended")
        self.assertEqual(tried(repo(native, m, rid(3), fp(9))), "bad_form", "the ended repo_id re-keyed back to life")
        self.assertEqual(tried(repo(native, "machine-c", rid(3), fp(9))), "bad_form", "the ended repo_id on another machine")
        self.assertEqual(tried(repo(native, m, rid(1), fp(9))), "bad_form", "an earlier repo_id")
        self.assertEqual(tried(repo(native, m, rid(9), fp(9))), "ok", "a new repository after the end")
        self.assertEqual(st.repo_ids, frozenset({rid(1), rid(2), rid(3)}))
        again = replay(log, CTX)
        self.assertEqual((again.repos, again.repo_ids), (st.repos, st.repo_ids), "replay from genesis gives the same")
        # (a Python bool is an int, and True == 1: replaces must still be an int that isn't one)
        one = replay([enc(x) for x in O["chain"][:1]], CTX)
        st = one
        push(next_entry(st, device_signer_at(one, "device-browser"), {"op": "repo", "project": pr, "machine": m, "repo_id": rid(10), "key_fp": fp(10)}))
        self.assertEqual(st.repos[f"{pr}/{m}"].seq, 1)
        b = device_signer_at(st, "device-browser")
        self.assertEqual(tried(next_entry(st, b, {"op": "repo", "project": pr, "machine": m, "repo_id": rid(11), "key_fp": fp(11), "replaces": True})), "bad_form", "replaces true at seq 1")
        self.assertEqual(tried(next_entry(st, b, {"op": "repo", "project": pr, "machine": m, "repo_id": rid(11), "key_fp": fp(11), "replaces": 1})), "ok", "control")
        self.assertEqual(replay([enc(x) for x in O["chain"]], CTX).repos, {}, "the fixture chain has none")

    def test_pin(self):
        ok = {"seq": 2, "hash": CHAIN.hashes[2]}
        self.assertEqual(code(lambda: replay([enc(x) for x in O["chain"]], CTX, ok)), "ok", "control")
        self.assertEqual(code(lambda: replay([enc(x) for x in O["chain"]], CTX, {"seq": 2, "hash": CHAIN.hashes[3]})), "chain_fork")


class Verifiers(unittest.TestCase):
    def test_cert_fingerprint(self):
        ctx = {**CTX, "chain": CHAIN}
        self.assertEqual(code(lambda: verify_host_cert(resign(O["host_cert"], lambda b: None), ctx)), "ok", "control")
        bad = resign(O["host_cert"], lambda b: b.update(fingerprint=b64(bytes(32))))
        self.assertEqual(code(lambda: verify_host_cert(bad, ctx)), "bad_form")

    def test_host_op_window(self):
        c = next(x for x in O["host_ops"] if x["expect"] == "ok")
        now = F["now_ms"]
        ctx = {**CTX, "chain": CHAIN, "host": F["ids"]["host"], "current_gen": c["current_gen"], "now": now, "seen_op": lambda _: False}

        def at(t):
            return resign(c["bytes"], lambda b: b.update(at_ms=t, not_after_ms=t + 5 * 60_000))

        self.assertEqual(code(lambda: verify_host_op(at(now + 5 * 60_000), ctx)), "ok", "5 minutes early: in the window")
        self.assertEqual(code(lambda: verify_host_op(at(now + 5 * 60_000 + 1), ctx)), "grant_expired", "one past it")

    def test_narrowing(self):
        g = json.loads(next(x for x in O["grants"] if x["expect"] == "ok")["bytes"])["body"]
        self.assertTrue(narrows_only(g, copy.deepcopy(g)), "the same grant")
        later = copy.deepcopy(g)
        later["not_after_ms"] = None if g["not_after_ms"] is not None else 1
        if g["not_after_ms"] is not None:
            self.assertFalse(narrows_only(g, later), "no expiry widens")
        later = copy.deepcopy(g)
        if g["not_after_ms"] is not None:
            later["not_after_ms"] += 1
            self.assertFalse(narrows_only(g, later), "a later expiry widens")
        later = copy.deepcopy(g)
        later["agents"][0]["model"] = "ollama/qwen2.5:7b"
        self.assertFalse(narrows_only(g, later), "a model the earlier grant didn't name is no narrowing")
        self.assertFalse(narrows_only(later, g), "nor is dropping it")
        later = copy.deepcopy(g)
        later["agents"][0]["broker"] = [*g["agents"][0]["broker"], "browser"]
        self.assertFalse(narrows_only(g, later), "adding the browser right widens")
        self.assertTrue(narrows_only(later, g), "removing it narrows")
        on, off = {**g, "host_engine": True}, {**g, "host_engine": False}
        self.assertFalse(narrows_only(g, on), "host_engine absent to true widens")
        self.assertFalse(narrows_only(off, on), "false to true widens")
        self.assertTrue(narrows_only(on, off), "true to false narrows")
        self.assertTrue(narrows_only(on, g), "true to absent narrows")
        self.assertTrue(narrows_only(g, off), "absent to false: the same, fail closed")


class Sessions(unittest.TestCase):
    """The result's mode is the signed body's alone; a record as before is drive and allows no streams."""

    def test_mode_from_the_body_only(self):
        st = replay([x.encode("utf-8") for x in F["bindings"]["chains"]["bound"]], CTX)
        ctx = {**CTX, "chain": st, "now": F["now_ms"]}
        cases = {c["name"]: c["bytes"].encode("utf-8") for c in F["browser_sessions"]}
        legacy = cases["a device record without mode or scope (as before): drive, agent"]
        r = open_browser_session(legacy, "aesgcm", {**ctx, "mode": "streams", "scope": "host", "key": "@host"})
        self.assertEqual((r["mode"], r["scope"], r["key"], allows_streams(r)), ("drive", "agent", F["ids"]["agent"], False))
        self.assertFalse(allows_streams({**r, "mode": "streams"}), "a mode laid over a drive result doesn't count")
        s = open_browser_session(cases["mode streams, scope agent"], "aesgcm", ctx)
        self.assertTrue(allows_streams(s))
        # (acceptMessage1's shape: the signed body as record, with mode and scope)
        self.assertTrue(allows_streams({"record": s["body"], "mode": "streams", "scope": "agent"}))
        self.assertFalse(allows_streams({"record": r["body"], "mode": "drive", "scope": "agent"}), "a legacy record, accept's shape")
        self.assertFalse(allows_streams({"record": r["body"], "mode": "streams", "scope": "agent"}), "a mode laid over a legacy record, accept's shape")
        agent = F["ids"]["agent"]
        self.assertEqual((r["slot"], s["slot"]), (agent, agent + "#streams"), "drive and streams of one agent: two slots")
        self.assertFalse(is_id(s["slot"]) or s["slot"] == HOST_SCOPE_KEY or STREAMS_SLOT_SUFFIX[0] in "abcdefghijklmnopqrstuvwxyz234567")
        h = open_browser_session(cases["scope host, mode streams, no agent (the key is @host)"], "aesgcm", ctx)
        self.assertEqual((h["scope"], h["key"], h["slot"], HOST_SCOPE_KEY, allows_streams(h)), ("host", "@host", "@host", "@host", True))
        self.assertFalse(any("@" in a for a in [F["ids"]["agent"]]) or not is_id(F["ids"]["agent"]), "an agent id is an id, never with @")
        self.assertFalse(is_id(HOST_SCOPE_KEY), "@host is no id")


class Schema(unittest.TestCase):
    def check(self, schema, value):
        return code(lambda: compile_schema(schema)(value))

    def test_pattern_end(self):
        s = {"type": "string", "pattern": "^a$"}
        self.assertEqual(self.check(s, "a"), "ok")
        self.assertEqual(self.check(s, "a\n"), "bad_form", "JavaScript's $ doesn't match before a final newline")

    def test_required(self):
        s = {"type": "object", "required": ["x"]}
        self.assertEqual(self.check(s, {"x": 1}), "ok")
        self.assertEqual(self.check(s, {}), "bad_form")

    def test_one_of(self):
        s = {"oneOf": [{"type": "integer"}, {"minimum": 0}]}
        self.assertEqual(self.check(s, -1), "ok", "one matches")
        self.assertEqual(self.check(s, 5), "bad_form", "both match")
        self.assertEqual(self.check(s, "x"), "ok", "a string: only the minimum (which ignores strings) matches")

    def test_max_length(self):
        s = {"type": "string", "maxLength": 2}
        self.assertEqual(self.check(s, "a\U0001F600"), "ok", "2 code points (3 UTF-16 units)")
        self.assertEqual(self.check(s, "abc"), "bad_form")

    def test_portable_patterns_only(self):
        for p in ["^\\d$", "(?=a)", "a$b"]:
            with self.subTest(pattern=p):
                with self.assertRaises(ValueError):
                    compile_schema({"pattern": p})


HOST = {"kind": "host", "id": F["ids"]["host"], "alg": "ed25519", "key": F["keys"]["host"]["key_id"]}
CERT = verify_host_cert(enc(O["host_cert"]), {**CTX, "chain": CHAIN})


class GrantAcks(unittest.TestCase):
    def ack(self, gen, signer=HOST, seed=None, host=None):
        body = {"at_ms": F["now_ms"], "aud": CTX["aud"], "fleet": CTX["fleet"], "gen": gen, "host": host or signer["id"], "narrowed": False, "restarted": []}
        return sign("sb.grant-ack.v1", signer, body, seed=seed)

    def verify(self, data, current_gen=3):
        return code(lambda: verify_grant_ack(data, {**CTX, "cert": CERT, "current_gen": current_gen}))

    def test_acks(self):
        self.assertEqual(self.verify(self.ack(3)), "ok", "the current generation")
        self.assertEqual(self.verify(self.ack(2)), "ok", "an older one")
        self.assertEqual(self.verify(self.ack(4)), "stale_generation", "ahead of the grant")
        self.assertEqual(self.verify(self.ack(3, seed=bytes.fromhex(F["keys"]["x1"]["seed"]))), "bad_signature", "another key under the host's name")
        other = {**HOST, "id": F["ids"]["agent"]}
        self.assertEqual(self.verify(self.ack(3, signer=other)), "bad_signature", "another host")
        self.assertEqual(self.verify(self.ack(3, host=F["ids"]["agent"])), "bad_signature", "a body for another host")
        device = device_signer("device-native")
        self.assertEqual(self.verify(self.ack(3, signer=device, host=F["ids"]["host"])), "bad_signature", "signed by a device")


class Revocations(unittest.TestCase):
    def revocation(self, signer, chain_seq, seed=None):
        body = {"at_ms": F["now_ms"], "aud": CTX["aud"], "fleet": CTX["fleet"], "chain_seq": chain_seq, "gen": 3, "host": F["ids"]["host"], "id": F["ids"]["agent"], "what": "agent"}
        return sign("sb.revocation.v1", signer, body, seed=seed)

    def test_revocations(self):
        native, native2 = device_signer("device-native"), device_signer("device-native-2")
        ctx = {**CTX, "chain": CHAIN}
        self.assertEqual(code(lambda: verify_revocation(self.revocation(native, 5), ctx)), "ok")
        self.assertEqual(code(lambda: verify_revocation(self.revocation(native, 5, seed=SEEDS[native2["key"]]), ctx)), "bad_signature", "another device's key")
        self.assertEqual(code(lambda: verify_revocation(self.revocation(native, 6), ctx)), "device_unknown", "a chain_seq past the head")
        # a removed signer: a revocation it signed before its removal still holds; one at or after it doesn't
        st, _ = apply_chain_entry(CHAIN, next_entry(CHAIN, native, {"op": "remove", "remove": native2["id"], "regrants": []}), CTX)
        ctx = {**CTX, "chain": st}
        self.assertEqual(code(lambda: verify_revocation(self.revocation(native2, 5), ctx)), "ok", "signed before its removal")
        self.assertEqual(code(lambda: verify_revocation(self.revocation(native2, 6), ctx)), "device_unknown", "signed at its removal")
        self.assertEqual(code(lambda: device_key(st, native2, 5)), "device_removed", "(where only a revocation is let through)")


class Malformed(unittest.TestCase):
    """Every node of every fixture object replaced by each kind of JSON value, one at a time, through its verifier:
    the result is a refusal or ok, never another exception. (Bytes stay canonical; the signature mostly won't hold.)"""

    KINDS = [None, True, 0, "x", [], {}, [[]], {"a": {}}]

    def variants(self, value):
        def walk(v, path):
            yield path
            if isinstance(v, dict):
                for k in v:
                    yield from walk(v[k], path + (k,))
            elif isinstance(v, list):
                for i, x in enumerate(v):
                    yield from walk(x, path + (i,))

        for path in walk(value, ()):
            if not path:
                continue
            for k in self.KINDS:
                w = copy.deepcopy(value)
                at = w
                for p in path[:-1]:
                    at = at[p]
                at[path[-1]] = copy.deepcopy(k)
                yield path, w

    def run_all(self, label, value, check, encode=True):
        n = 0
        for path, w in self.variants(value):
            data = canon_bytes(w) if encode else w
            try:
                check(data)
            except FleetError:
                pass
            except Exception as e:  # noqa: BLE001 (the finding this row exists for)
                self.fail(f"{label} at {path}: {type(e).__name__}: {e}")
            n += 1
        return n

    def test_fleet_objects(self):
        n = 0
        ctx = {**CTX, "chain": CHAIN}
        for i, x in enumerate(O["chain"]):
            st = replay([enc(y) for y in O["chain"][:i]], CTX) if i else None
            n += self.run_all(f"chain {i}", json.loads(x), lambda d: apply_chain_entry(st, d, CTX))
        n += self.run_all("host cert", json.loads(O["host_cert"]), lambda d: verify_host_cert(d, ctx))
        for c in O["grants"][:3]:
            n += self.run_all("grant", json.loads(c["bytes"]), lambda d: verify_grant(d, {**ctx, "cert": CERT, "current": None, "now": F["now_ms"]}))
        for c in O["host_ops"][:2]:
            n += self.run_all("host op", json.loads(c["bytes"]), lambda d: verify_host_op(d, {**ctx, "host": F["ids"]["host"], "current_gen": 3, "now": F["now_ms"], "seen_op": lambda _: False}))
        for c in O["approvals"][:3]:
            n += self.run_all("approval", json.loads(c["bytes"]), lambda d: verify_approval(d, {**ctx, "now": F["now_ms"], "expect": c["expect_op"], "current": c.get("current"), "used": lambda a: False}))
        ack = json.loads(GrantAcks().ack(3))
        n += self.run_all("ack", ack, lambda d: verify_grant_ack(d, {**CTX, "cert": CERT, "current_gen": 3}))
        rev = json.loads(Revocations().revocation(device_signer("device-native"), 5))
        n += self.run_all("revocation", rev, lambda d: verify_revocation(d, ctx))
        self.assertGreater(n, 1000)

    def test_hpke_objects(self):
        H = json.loads((ROOT / "test" / "fixtures" / "fleet-hpke-fixtures.json").read_text(encoding="utf-8"))
        hctx = {"aud": H["aud"], "fleet": H["ids"]["fleet"]}
        chain = replay([enc(x) for x in H["chain"]], hctx)
        cert = verify_host_cert(enc(H["host_cert"]), {**hctx, "chain": chain})
        ek = derive_key_pair(bytes.fromhex(H["host_enc_ikm"]))
        n = 0
        for c in H["packages"][:2]:
            x = c["ctx"]
            v = {**hctx, "chain": chain, "cert": cert, "host_revoked": lambda _: False, "enc_key": ek, "current_gen": x["current_gen"], "grant": H["grant"], "now": x["now_ms"], "revoked": lambda p: False, "opened": lambda p: False}
            n += self.run_all("package", json.loads(c["bytes"]), lambda d: verify_package(d, v))
        for c in H["caps"][:2]:
            n += self.run_all("cap", c["response"], lambda r: open_cap(r, {**c["ctx"], "now": c["ctx"]["now_ms"], "enc_key": ek}), encode=False)
            for bad in (None, [], "x", 1):
                try:
                    open_cap(bad, {**c["ctx"], "now": c["ctx"]["now_ms"], "enc_key": ek})
                except FleetError:
                    pass
        self.assertGreater(n, 100)


# ---- the pairing census (the Python library's; the JavaScript one is in test/fleet-network-topology.test.mjs) ----------

# (the tags references in the package that pair no two agents, each pinned by its file and exact text (stripped): a
#  change to one, or a new one, is reported until it is reviewed and listed here, or goes through the rule)
PAIRING_KNOWN = {
    ("python/sagebrush_fleet/host_message.py", 'tags = g.get("tags") if isinstance(g, dict) else None'),
    ("python/sagebrush_fleet/verify.py", 'if p is None or a["client"] != p["client"] or a.get("model") != p.get("model") or (a.get("root") and not p.get("root")) or not sub(a["tags"], p["tags"]) or not sub(a["broker"], p["broker"]):'),
    ("python/sagebrush_fleet/verify.py", 'if h is not None and h["host"] == g["host"] and not any(a["agent"] == h["agent"] and t["tag"] in a["tags"] for a in g["agents"]):'),
}


def _is_tags_value(node):
    """A grant entry's tags: x["tags"], x.get("tags", ...) or dict.get(x, "tags", ...)."""
    tag = lambda n: isinstance(n, ast.Constant) and n.value == "tags"  # noqa: E731
    if isinstance(node, ast.Subscript):
        return tag(node.slice)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get":
        if isinstance(node.func.value, ast.Name) and node.func.value.id == "dict":
            return len(node.args) >= 2 and tag(node.args[1])
        return len(node.args) >= 1 and tag(node.args[0])
    return False


def pairing_census(sources, known=PAIRING_KNOWN):
    """By the syntax tree (so no spacing, comment, line break or parenthesis hides one): every reference to a grant
    entry's tags that is neither iterated (a for or a comprehension's source) nor the comparator of the rule's exact
    shape, `X in <tags> and pair_allowed(X, ...)` on the same name X, unless listed. Reported as "file:line" at the
    reference's last line. A tags value under another name is reported where it is taken (its reference isn't
    iterated)."""
    out = []
    for rel, text in sources:
        tree, lines = ast.parse(text), text.split("\n")
        ok = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                ok.add(id(node.iter))
            if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
                for a, b in zip(node.values, node.values[1:]):
                    if (isinstance(a, ast.Compare) and len(a.ops) == 1 and isinstance(a.ops[0], ast.In) and isinstance(a.left, ast.Name)
                            and isinstance(b, ast.Call) and isinstance(b.func, ast.Name) and b.func.id == "pair_allowed"
                            and b.args and isinstance(b.args[0], ast.Name) and b.args[0].id == a.left.id):
                        ok.add(id(a.comparators[0]))
        for node in ast.walk(tree):
            if _is_tags_value(node) and id(node) not in ok and (rel, lines[node.end_lineno - 1].strip()) not in known:
                out.append(f"{rel}:{node.end_lineno}")
    return sorted(set(out), key=lambda r: (r.split(":")[0], int(r.split(":")[1])))


def pairing_callers(sources):
    """Every reference to pair_allowed, as "file:what": a call (plain, or qualified as x.pair_allowed) named by its
    innermost enclosing function; "reference@<function>" for anything else (an alias by assignment); "alias" for an
    import that renames it, either way round (`pair_allowed as p`, `x as pair_allowed`). Its def and a plain import
    aren't references."""
    out = []
    for rel, text in sources:
        tree = ast.parse(text)

        def visit(node, fn):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn = node.name
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                out.extend(f"{rel}:alias" for a in node.names if a.asname is not None and "pair_allowed" in (a.name.split(".")[-1], a.asname))
                return
            named = lambda n: (isinstance(n, ast.Name) and n.id == "pair_allowed") or (isinstance(n, ast.Attribute) and n.attr == "pair_allowed")  # noqa: E731
            if isinstance(node, ast.Call) and named(node.func):
                out.append(f"{rel}:{fn}")
                for child in [*node.args, *node.keywords]:
                    visit(child, fn)
                return
            if named(node):
                out.append(f"{rel}:reference@{fn}")
                return
            for child in ast.iter_child_nodes(node):
                visit(child, fn)

        visit(tree, "<top>")
    return sorted(out)


class PairingCensus(unittest.TestCase):
    def test_the_package(self):
        pkg = ROOT / "python" / "sagebrush_fleet"
        sources = [(p.relative_to(ROOT).as_posix(), p.read_text(encoding="utf-8")) for p in sorted(pkg.rglob("*.py"))]
        self.assertEqual(pairing_census(sources), [])
        self.assertEqual(pairing_callers(sources), ["python/sagebrush_fleet/host_message.py:check_agent_rights"])

    def test_rows(self):
        def py(src, known=PAIRING_KNOWN):
            return pairing_census([("python/x.py", src)], known)

        # (a bare intersection is found; the real site, in the rule's shape, passes, on one line or wrapped)
        self.assertEqual(py('ok = any(t in to["tags"] for t in frm["tags"])'), ["python/x.py:1"])
        self.assertEqual(py('ok = any(t in to["tags"] and pair_allowed(t, a, b, g) for t in frm["tags"])'), [])
        self.assertEqual(py('ok = any(\n    t in to["tags"]\n    and pair_allowed(t, a, b, g)\n    for t in frm["tags"])'), [])
        # (a call anywhere but in the rule's shape clears nothing)
        self.assertEqual(py('ok = any(t in to["tags"] for t in frm["tags"])  # pair_allowed(t)'), ["python/x.py:1"])
        self.assertEqual(py('ok = t in to["tags"] and pair_allowed(u, a, b, g)'), ["python/x.py:1"])
        self.assertEqual(py('ok = t in to["tags"] and pair_allowed(t[1:], a, b, g)'), ["python/x.py:1"])
        self.assertEqual(py('def f():\n    ok = pair_allowed(t, a, b, g)\n    return any(\n        t in to["tags"] for t in frm["tags"])'), ["python/x.py:4"])
        # (no spacing, comment, line break, parenthesis or spelling of the lookup hides one)
        self.assertEqual(py('ok = any(t in\n    to["tags"] for t in frm["tags"])'), ["python/x.py:2"])
        self.assertEqual(py('ok = t in to[  # c\n  "tags"]'), ["python/x.py:2"])
        self.assertEqual(py('ok = t in (to["tags"])'), ["python/x.py:1"])
        self.assertEqual(py('ok = t in to.get("tags", [])'), ["python/x.py:1"])
        self.assertEqual(py('ok = t in to.get ("tags", [])'), ["python/x.py:1"])
        self.assertEqual(py('ok = t in to.get(  # c\n  "tags")'), ["python/x.py:2"])
        self.assertEqual(py('ok = t in dict.get(to, "tags", [])'), ["python/x.py:1"])
        self.assertEqual(py('ok = t in agents[\n    i\n]["tags"]'), ["python/x.py:3"])
        self.assertEqual(py('ok = t in entry(g)["tags"]'), ["python/x.py:1"])
        self.assertEqual(py('ok = to["tags"].__contains__(t)'), ["python/x.py:1"])
        self.assertEqual(py('ts = to["tags"]\nok = t in ts'), ["python/x.py:1"], "taken under another name: reported where taken")
        self.assertEqual(py('ok = any(x for x in frm["tags"] if t in to["tags"])'), ["python/x.py:1"], "a test in a for clause's condition")
        # (iterating is no membership test; text in a string is nothing; a listed line passes only exactly as listed)
        self.assertEqual(py('for t in frm["tags"]:\n    x = [u for u in g["tags"]]\nfor a, b in g["tags"]:\n    pass'), [])
        self.assertEqual(py('s = \'t in to["tags"]\''), [])
        line = 'ok = t in to["tags"]'
        self.assertEqual(py(line, {("python/x.py", line)}), [])
        self.assertEqual(py(line + " or x", {("python/x.py", line)}), ["python/x.py:1"])
        self.assertEqual(pairing_census([("python/y.py", line)], {("python/x.py", line)}), ["python/y.py:1"], "listed for another file")
        # (the callers: by the tree, so any spacing; and by enclosing function)
        site = "def check_agent_rights(m, ctx):\n    return any(t in to[\"tags\"] and {} for t in frm[\"tags\"])\n"
        for call in ["pair_allowed(t, a)", "pair_allowed (t, a)", "pair_allowed(  # c\n        t, a)", "pair_allowed \\\n        (t, a)"]:
            self.assertEqual(pairing_callers([("python/x.py", site.format(call))]), ["python/x.py:check_agent_rights"], call)
        self.assertEqual(pairing_callers([("python/x.py", site.format("True") + "def other():\n    return pair_allowed(t, a)\n")]), ["python/x.py:other"], "moved")
        self.assertEqual(pairing_callers([("python/x.py", "def f():\n    p = pair_allowed\n    return p(t, a)\n")]), ["python/x.py:reference@f"], "an alias")
        self.assertEqual(pairing_callers([("python/x.py", "from .h import pair_allowed\n__all__ = ['pair_allowed']\ndef pair_allowed(t):\n    pass\n")]), [])
        # (renamed on import, either way round: an alias, whatever it is then called as)
        self.assertEqual(pairing_callers([("python/x.py", "from .host_message import pair_allowed as p\ndef other():\n    return p(t, a, b, g)\n")]), ["python/x.py:alias"])
        self.assertEqual(pairing_callers([("python/x.py", "from .o import other as pair_allowed\n")]), ["python/x.py:alias"])
        self.assertEqual(pairing_callers([("python/x.py", "import sagebrush_fleet.host_message.pair_allowed as p\n")]), ["python/x.py:alias"])
        # (a qualified call is a call, named by its function; a qualified reference is a reference)
        self.assertEqual(pairing_callers([("python/x.py", "def other():\n    return host_message.pair_allowed(t, a, b, g)\n")]), ["python/x.py:other"])
        self.assertEqual(pairing_callers([("python/x.py", "def other():\n    p = host_message.pair_allowed\n    return p(t)\n")]), ["python/x.py:reference@other"])


if __name__ == "__main__":
    unittest.main()
