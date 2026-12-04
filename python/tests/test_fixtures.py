"""Every case of the shared fleet fixtures through the Python verifier, as test/fleet-fixture-cases.mjs runs them
through the JavaScript core: the same inputs, and the same result ("ok" or the refusal's code) for each.

Run from anywhere: python -I python/tests/test_fixtures.py -v
"""

import hmac as std_hmac
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from sagebrush_fleet import (  # noqa: E402
    FleetError, apply_chain_entry, canon_text, derive_key_pair, device_key, is_id, key_id, open_cap, open_envelope,
    parse_canonical, replay, service_key_at, lease_key_at, verify_lease_request, verify_execution_lease, verify_fence_ack, unb64, verify_approval, verify_grant, verify_grant_ack, verify_host_cert, verify_host_op,
    verify_package, verify_strict, verify_transfer_receipt, check_transfer_for_host, open_browser_session, open_by_bound, open_host_candidates, usable_candidates,
)
from sagebrush_fleet.candidates import FLEET_LISTEN_PORT, dial_allowed, parse_ip  # noqa: E402
from sagebrush_fleet.host_message import check_agent_message, pair_allowed, verify_host_message  # noqa: E402
from sagebrush_fleet.chain import check_repo_key, repo_key_fp  # noqa: E402
from sagebrush_fleet.verify import verify_repo_key, verify_repo_offer  # noqa: E402
from sagebrush_fleet.fleet_head import FRESHNESS_CONTROL_EVENTS, FRESHNESS_DEADLINE_MS, finalize_fleet_head, fresh_init, freshness, verify_fleet_head  # noqa: E402
from sagebrush_fleet.hpke import Recipient, Sender, receive_export, send_export  # noqa: E402

FIXTURES = ROOT / "test" / "fixtures"
# (the JavaScript checker's case counts: a fixture file that loses cases fails here, not silently)
COUNTS = {"fleet": 712, "hpke": 34}


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def result(fn):
    try:
        fn()
        return "ok"
    except FleetError as e:
        return e.code


def enc(s):
    return s.encode("utf-8")


class Cases(unittest.TestCase):
    """Each group is one test; each case a subTest, so every mismatch is reported with its group and name."""

    ran = {}

    def each(self, group, cases):
        n = 0
        for name, got, expect in cases:
            n += 1
            with self.subTest(group=group, case=name):
                self.assertEqual(got, expect)
        self.assertGreater(n, 0, f"{group}: no cases")
        Cases.ran[group] = n
        return n


class FleetFixtures(Cases):
    @classmethod
    def setUpClass(cls):
        cls.F = load("fleet-fixtures.json")
        cls.ctx = {"aud": cls.F["aud"], "fleet": cls.F["ids"]["fleet"]}

    def test_canonical(self):
        self.each("canonical", ((c["name"], result(lambda: parse_canonical(unb64(c["bytes_b64"]))), c["expect"]) for c in self.F["canonical"]))

    def test_base64url(self):
        self.each("base64url", ((c["name"], result(lambda: unb64(c["value"], c.get("len"))), c["expect"]) for c in self.F["base64url"]))

    def test_ids(self):
        self.each("ids", ((c["value"], "ok" if is_id(c["value"]) else "bad_form", c["expect"]) for c in self.F["ids_cases"]))

    def test_ed25519(self):
        self.each("ed25519", ((c["name"], verify_strict(unb64(c["public"], 32), unb64(c["msg_b64"]), unb64(c["sig"], 64)), c["expect"]) for c in self.F["ed25519"]))

    def test_chain(self):
        def run(c):
            def go():
                st = replay([enc(x) for x in c["entries"]], self.ctx, c.get("pin"))
                if c.get("append"):
                    apply_chain_entry(st, enc(c["append"]), self.ctx)
            return result(go)

        self.each("chain", ((c["name"], run(c), c["expect"]) for c in self.F["chain"]["cases"]))

    def test_service_keys(self):
        sk = replay([enc(x) for x in self.F["service_keys"]["chain"]], self.ctx)
        self.each("service_keys", ((c["name"], result(lambda: service_key_at(sk, c["signer"], c["chain_seq"])), c["expect"]) for c in self.F["service_keys"]["cases"]))

    def test_lease_keys(self):
        L = self.F["lease_keys"]

        def run(c):
            def go():
                st = replay([enc(x) for x in c["entries"]], self.ctx)
                if c.get("append"):
                    apply_chain_entry(st, enc(c["append"]), self.ctx)
            return result(go)

        self.each("lease_chain", ((c["name"], run(c), c["expect"]) for c in L["chain_cases"]))
        lk = replay([enc(x) for x in L["chain"]], self.ctx)
        at = {"lease": lease_key_at, "service": service_key_at}
        self.each("lease_keys", ((c["name"], result(lambda: at[c["lookup"]](lk, c["signer"], c["chain_seq"])), c["expect"]) for c in L["cases"]))

    def test_fence_acks(self):
        A = self.F["fence_acks"]
        ac = replay([enc(x) for x in A["chain"]], self.ctx)
        cert = verify_host_cert(enc(A["host_cert"]), {**self.ctx, "chain": ac})
        rows = []
        for c in A["cases"]:
            got = {}

            def go(c=c, got=got):
                got["hash"] = verify_fence_ack(enc(c["bytes"]), {**self.ctx, "cert": cert})["hash"]
            rows.append((c["name"], result(go), c["expect"]))
            if c.get("hash"):
                rows.append((f"{c['name']}: its hash", got.get("hash"), c["hash"]))
        self.each("fence_acks", rows)

    def test_leases(self):
        E = self.F["leases"]
        lc = replay([enc(x) for x in E["chain"]], self.ctx)
        cert = verify_host_cert(enc(E["host_cert"]), {**self.ctx, "chain": lc})
        rows = []
        for c in E["requests"]:
            got = {}

            def go(c=c, got=got):
                got["hash"] = verify_lease_request(enc(c["bytes"]), {**self.ctx, "cert": cert})["hash"]
            rows.append((c["name"], result(go), c["expect"]))
            if c.get("hash"):
                rows.append((f"{c['name']}: its hash", got.get("hash"), c["hash"]))
        self.each("lease_requests", rows)
        ctx = {**self.ctx, "chain": lc, "host": E["host"], "host_key": E["host_key"]}
        self.each("leases", ((c["name"], result(lambda c=c: verify_execution_lease(enc(c["bytes"]), {**ctx, "outstanding": c["outstanding"]})), c["expect"]) for c in E["leases"]))

    def objects(self):
        O = self.F["objects"]
        st = replay([enc(x) for x in O["chain"]], self.ctx)
        cert = verify_host_cert(enc(O["host_cert"]), {**self.ctx, "chain": st})
        return O, st, cert

    def test_envelopes(self):
        O, st, _ = self.objects()
        resolve = lambda s, t, b: device_key(st, s, b.get("chain_seq")).raw  # noqa: E731
        self.each("envelopes", ((c["name"], result(lambda: open_envelope(enc(c["bytes"]), {**(c.get("ctx") or self.ctx), "resolve_key": resolve})), c["expect"]) for c in O["envelopes"]))

    def test_grants(self):
        O, st, cert = self.objects()

        def run(c):
            cur = c.get("current")
            current = cur and {"gen": cur["gen"], "bytes": enc(cur["bytes"]), "body": json.loads(cur["bytes"])["body"]}
            return result(lambda: verify_grant(enc(c["bytes"]), {**self.ctx, "chain": st, "cert": cert, "current": current, "now": self.F["now_ms"]}))

        self.each("grants", ((c["name"], run(c), c["expect"]) for c in O["grants"]))

    def test_model_bounds(self):
        schema = json.loads((ROOT / "schema" / "fleet" / "fleet.schema.json").read_text(encoding="utf-8"))
        m = schema["$defs"]["grant_agent"]["properties"]["model"]
        self.assertEqual({k: m[k] for k in ("pattern", "minLength", "maxLength")}, self.F["model_bounds"])

    def test_broker_rights(self):
        schema = json.loads((ROOT / "schema" / "fleet" / "fleet.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["$defs"]["right"]["enum"], self.F["broker_rights"])
        self.assertIn("browser", self.F["broker_rights"])

    def test_grant_acks(self):
        O, _, cert = self.objects()
        self.each("grant_acks", ((c["name"], result(lambda: verify_grant_ack(enc(c["bytes"]), {**self.ctx, "cert": cert, "current_gen": c["current_gen"]})), c["expect"]) for c in O["grant_acks"]))

    def test_host_ops(self):
        O, st, _ = self.objects()
        self.each("host_ops", ((c["name"], result(lambda: verify_host_op(enc(c["bytes"]), {
            **self.ctx, "chain": st, "host": self.F["ids"]["host"], "current_gen": c["current_gen"], "now": self.F["now_ms"], "seen_op": lambda _: False,
        })), c["expect"]) for c in O["host_ops"]))

    def test_approvals(self):
        O, st, _ = self.objects()
        self.each("approvals", ((c["name"], result(lambda: verify_approval(enc(c["bytes"]), {
            **self.ctx, "chain": st, "now": self.F["now_ms"], "expect": c["expect_op"], "current": c.get("current"), "used": lambda a: a in c["used"],
        })), c["expect"]) for c in O["approvals"]))

    def test_transfer_receipts(self):
        X = self.F["transfers"]
        chains = {"honest": replay([enc(x) for x in X["chain"]], self.ctx), "removed": replay([enc(x) for x in X["chain_removed"]], self.ctx)}
        self.each("transfer_receipts", ((c["name"], result(lambda: verify_transfer_receipt(
            {"transfer": enc(c["transfer"]), "receipt": enc(c["receipt"])}, {**self.ctx, "chain": chains[c.get("chain", "honest")]})), c["expect"]) for c in X["receipts"]))

    def test_transfer_hosts(self):
        def host_of(r):
            return {
                "id": r["id"], "fingerprint": r["fingerprint"],
                "grant_hash_at": lambda g: (r["grants"].get(str(g)) or {}).get("hash"),
                "grant_lists_agent": lambda g, a: a in (r["grants"].get(str(g)) or {}).get("agents", []),
                "listed_since": lambda a: r["listed_since"].get(a), "entry_gen": lambda a: r["entry_gen"].get(a),
                "accepted_transfer": lambda a: r["accepted"].get(a), "nonce_seen": lambda x: r["nonces"].get(x),
            }

        def run(c):
            out = {}
            got = result(lambda: out.update(check_transfer_for_host({"transfer": c["pair"]["transfer"], "transfer_hash": c["pair"]["transferHash"]}, host_of(c["host"]))))
            return f"ok first={str(out['first']).lower()}" if got == "ok" else got

        self.each("transfer_hosts", ((c["name"], run(c), f"ok first={str(c['first']).lower()}" if c["expect"] == "ok" else c["expect"]) for c in self.F["transfers"]["hosts"]))

    def bound_chains(self):
        W = self.F["bindings"]
        return W, {k: replay([enc(x) for x in v], self.ctx) for k, v in W["chains"].items()}

    def test_bound_records(self):
        W, bc = self.bound_chains()
        self.each("bound_records", ((c["name"], result(lambda: open_by_bound(enc(c["bytes"]), {**self.ctx, "chain": bc[c.get("chain", "bound")], "now": self.F["now_ms"]},
                                                                             c.get("type", "sb.browser-session.v1"), c.get("schema", "browser-session"))), c["expect"]) for c in W["records"]))

    def test_browser_sessions(self):
        _, bc = self.bound_chains()

        def run(c):
            out = {}
            got = result(lambda: out.update(open_browser_session(enc(c["bytes"]), c.get("suite", "aesgcm"), {**self.ctx, "chain": bc["bound"], "now": self.F["now_ms"]})))
            return f"ok {out['mode']} {out['scope']} {out['key']}" if got == "ok" else got

        self.each("browser_sessions", ((c["name"], run(c), f"ok {c['opened']}" if c["expect"] == "ok" else c["expect"]) for c in self.F["browser_sessions"]))

    def test_host_candidates(self):
        C = self.F["host_candidates"]
        chain = replay([enc(x) for x in C["chain"]], self.ctx)
        cert = verify_host_cert(enc(C["host_cert"]), {**self.ctx, "chain": chain})
        keys = {name: derive_key_pair(bytes.fromhex(p["enc_ikm"])) for name, p in C["peers"].items()}

        def self_of(s):
            if s is None:
                return None
            if s == "p2-as-p1":
                return {"host": C["peers"]["p1"]["host"], "enc_key": keys["p2"]}
            return {"host": C["peers"][s]["host"], "enc_key": keys[s]}

        def addrs(lst):
            return " ".join(c["addr"] for c in lst)

        rows = []
        for c in C["cases"]:
            x, out = c["ctx"], {}
            cur = x.get("current")
            ctx = {
                **self.ctx, "cert": cert, "host_revoked": lambda _, x=x: x.get("revoked") is True, "now": self.F["now_ms"], "self": self_of(x.get("self")),
                "current": cur and {"rev": cur["rev"], "bytes": enc(cur["bytes"])},
            }
            rows.append((c["name"], result(lambda c=c, ctx=ctx, out=out: out.setdefault("r", open_host_candidates(enc(c["bytes"]), ctx))), c["expect"]))
            r = out.get("r")
            if c.get("browser") is not None:
                rows.append((c["name"] + ": its browser entries", r and addrs(r["browser"]), " ".join(c["browser"])))
            if c.get("host") is not None:
                rows.append((c["name"] + ": its host entries", r and addrs(r["host"]), " ".join(c["host"])))
        rows.append(("the fleet listener's port", FLEET_LISTEN_PORT, C["listen_port"]))
        self.each("host_candidates", rows)

        def usable(c):
            out = {}
            got = result(lambda: out.setdefault("u", usable_candidates(c["list"], c["opts"])))
            return addrs(out["u"]) if got == "ok" else got

        self.each("usable_candidates", ((c["name"], usable(c), " ".join(c["expect"]) if isinstance(c["expect"], list) else c["expect"]) for c in C["usable"]))

        def dial(c):
            out = {}
            got = result(lambda: out.setdefault("a", dial_allowed(c["candidate"], parse_ip(c["ip"]), c["opts"])))
            return f"ok {'true' if out['a'] else 'false'}" if got == "ok" else got

        self.each("dial_allowed", ((c["name"], dial(c), f"ok {'true' if c['allowed'] else 'false'}" if c["expect"] == "ok" else c["expect"]) for c in C["dial"]))

    def test_host_messages(self):
        M = self.F["host_messages"]
        chain = replay([enc(x) for x in M["chain"]], self.ctx)
        cert = verify_host_cert(enc(M["host_cert"]), {**self.ctx, "chain": chain})

        def run(c):
            x, out = c["ctx"], {}

            def go():
                body = verify_host_message(enc(c["bytes"]), {**self.ctx, "cert": cert, "host_revoked": lambda _: x.get("revoked") is True})["body"]
                out["r"] = check_agent_message(body, {
                    "host": x.get("host", M["host"]), "channel": x.get("channel", M["channel"]), "chain": chain,
                    "sender_grant": M["grants"][x.get("sender", "sender")], "recipient_grant": M["grants"][x.get("recipient", "recipient")],
                    "now": self.F["now_ms"], "seen": lambda frm, i: i in x.get("seen", []) and frm == x.get("seen_host", body["from_host"]), "sent_in_window": lambda _: x.get("sent", 0),
                    "active": lambda _: x.get("active", True),
                })
            got = result(go)
            if got != "ok":
                return got
            r = out["r"]
            return "deliver" if r["deliver"] else " ".join(["fetch"] + [k for k in ("chain", "grant") if r["fetch"][k]])

        self.each("host_messages", ((c["name"], run(c), c["outcome"] if c["expect"] == "ok" else c["expect"]) for c in M["cases"]))

    def test_pair_allowed_plain_types_only(self):
        # (the hub's fields are a built-in dict's own entries, built-in strings, each an id: a subclass that invents
        #  entries through get/__len__/__getitem__, or a string that compares equal to anything, admits nothing)
        p = self.F["host_messages"]["pairs"][0]
        H, A, B, T = p["from"]["host"], p["from"]["agent"], p["to"]["agent"], p["tag"]
        frm, to = {"host": H, "agent": A}, {"host": H, "agent": B}

        def g(hub, d=dict):
            return {"tags": [d(tag=T, name="n", topology="star", hub=hub)]}

        self.assertTrue(pair_allowed(T, frm, to, [g({"host": H, "agent": A})]), "the control: a plain hub")

        class Invent(dict):
            def get(self, k, default=None):
                return {"host": H, "agent": A}.get(k, default)

            def __getitem__(self, k):
                return {"host": H, "agent": A}[k]

            def __len__(self):
                return 2

        self.assertFalse(pair_allowed(T, frm, to, [g(Invent())]), "an empty dict subclass inventing its fields")

        class Anything(str):
            def __eq__(self, other):
                return True

            __hash__ = str.__hash__

        self.assertFalse(pair_allowed(T, frm, to, [g({"host": Anything(H), "agent": Anything(B)})]), "a str subclass equal to any id")
        self.assertFalse(pair_allowed(T, frm, to, [g({"host": H, "agent": A}, d=Invent)]), "a definition that is a subclass")

    def test_host_message_ctx_as_given(self):
        # (check_agent_message hands the receiver's own ctx to the rights half, never a copy: a ctx whose callbacks come
        #  from its class, here a dict subclass's __missing__, still delivers)
        M = self.F["host_messages"]
        chain = replay([enc(x) for x in M["chain"]], self.ctx)
        cert = verify_host_cert(enc(M["host_cert"]), {**self.ctx, "chain": chain})
        c = next(c for c in M["cases"] if c["name"] == "a message")
        body = verify_host_message(enc(c["bytes"]), {**self.ctx, "cert": cert, "host_revoked": lambda _: False})["body"]

        class Ctx(dict):
            def __missing__(self, k):
                if k == "active":
                    return lambda agent: any(a["agent"] == agent for a in self["recipient_grant"]["body"]["agents"])
                raise KeyError(k)

        ctx = Ctx(host=M["host"], channel=M["channel"], chain=chain, sender_grant=M["grants"]["sender"], recipient_grant=M["grants"]["recipient"],
                  now=self.F["now_ms"], seen=lambda frm, i: False, sent_in_window=lambda _: 0)
        self.assertEqual(check_agent_message(body, ctx), {"deliver": True, "op": "message.send"})
        self.each("network_pairs", ((c["name"], pair_allowed(c["tag"], c["from"], c["to"], c["grants"]), c["allowed"]) for c in M["pairs"]))

    def test_fleet_heads(self):
        FH = self.F["fleet_heads"]
        chain = replay([enc(x) for x in FH["chain"]], self.ctx)

        def run(c):
            x, out = c["ctx"], {}
            got = result(lambda: out.setdefault("r", verify_fleet_head(enc(c["bytes"]), {
                **self.ctx, "chain": chain, "host": FH["host"], "nonce": x.get("nonce", FH["nonce"]), "nonce_seen": lambda n: n in x.get("seen", []),
                "now": FH["now_ms"], "known": x.get("known", FH["known"]),
            })))
            return out["r"]["status"] if got == "ok" else got

        self.each("fleet_heads", ((c["name"], run(c), c["status"] if c["expect"] == "ok" else c["expect"]) for c in FH["cases"]))

        def js(v):
            return "true" if v is True else "false" if v is False else str(v)

        def shown(o, e):
            parts = [js(o["admit"]), o["live"]]
            if "fetch" in e:
                parts.append(js(o["fetch"]))
            if "pins" in e:
                parts.append(canon_text(o["state"]["pins"]))
            return " ".join(parts)

        def want(e):
            parts = [js(e["admit"]), e["live"]]
            if "fetch" in e:
                parts.append(js(e["fetch"]))
            if "pins" in e:
                parts.append(canon_text(e["pins"]))
            return " ".join(parts)

        def sequence(c):
            st, got, exp = fresh_init(FH["known"]), [], []
            for step in c["steps"]:
                o = freshness(st, step["event"], step["mono"])
                got.append(shown(o, step["expect"]))
                exp.append(want(step["expect"]))
                st = o["state"]
            return " | ".join(got), " | ".join(exp)

        rows = [(c["name"], *sequence(c)) for c in FH["freshness"]]
        fetched = {k: replay([enc(x) for x in v], self.ctx) for k, v in FH["finalize"]["chains"].items()}
        grant = {"gen": FH["known"]["grant_gen"], "digest": FH["known"]["grant_digest"]}
        for c in FH["finalize"]["cases"]:
            st = freshness(fresh_init(FH["known"]), {"kind": "poll-sent", "nonce": FH["nonce"]}, 0)["state"]
            out = {}

            def first(c=c):
                r = verify_fleet_head(enc(c["bytes"]), {**self.ctx, "chain": chain, "host": FH["host"], "nonce": FH["nonce"], "nonce_seen": lambda _: False,
                                                        "now": FH["now_ms"], "known": FH["known"]})
                if r["status"] != "ahead":
                    raise AssertionError("not ahead at the pin")
            one = result(first)
            got = result(lambda c=c: out.setdefault("t", finalize_fleet_head(enc(c["bytes"]), fetched[c["fetched"]], {
                **self.ctx, "host": FH["host"], "nonce": FH["nonce"], "nonce_seen": lambda _, c=c: c.get("nonce_seen") is True, "now": c.get("now_ms", FH["now_ms"]),
                "grant": c.get("grant", grant)})))
            t = out.get("t")
            o = freshness(st, {"kind": "poll-ok-ahead-verified", "receipt": t} if t else {"kind": "poll-invalid"}, 1000)
            rows.append(("finalize: " + c["name"], f"{one} {got} {js(o['admit'])}", f"ok {c['expect']} {js(c['resumes'])}"))
        rows.append(("the deadline and the control events", f"{FRESHNESS_DEADLINE_MS} {','.join(FRESHNESS_CONTROL_EVENTS)}", f"{FH['deadline_ms']} {','.join(FH['control_events'])}"))
        self.each("freshness", rows)

    def test_repo_statements(self):
        RS = self.F["repo_statements"]
        chain = replay([enc(x) for x in RS["chain"]], self.ctx)
        cert = verify_host_cert(enc(RS["host_cert"]), {**self.ctx, "chain": chain})
        # (an accepted statement's returned body is the signed one: the release returns it, the offer returns { body, bound })
        def key(c):
            out = {}
            got = result(lambda: out.setdefault("r", verify_repo_key(enc(c["bytes"]), unb64(c["key"]), {**self.ctx, "chain": chain, "host": RS["host"], "now": self.F["now_ms"]})))
            return f"ok {'true' if out['r'] == json.loads(c['bytes'])['body'] else 'false'}" if got == "ok" else got

        self.each("repo_keys", ((c["name"], key(c), "ok true" if c["expect"] == "ok" else c["expect"]) for c in RS["keys"]))

        def offer(c):
            out = {}
            got = result(lambda: out.setdefault("r", verify_repo_offer(enc(c["bytes"]), unb64(c["key"]), {
                **self.ctx, "chain": chain, "cert": cert, "project": self.F["repo_bindings"]["project"], "machine": c.get("machine", "machine-c"), "now": self.F["now_ms"]})))
            if got != "ok":
                return got
            same = "true" if out["r"]["body"] == json.loads(c["bytes"])["body"] else "false"
            return f"ok {'true' if out['r']['bound'] else 'false'} {same}"

        self.each("repo_offers", ((c["name"], offer(c), f"ok {'true' if c['bound'] else 'false'} true" if c["expect"] == "ok" else c["expect"]) for c in RS["offers"]))

    def test_repo_bindings(self):
        RB = self.F["repo_bindings"]
        chains = {k: replay([enc(x) for x in v], self.ctx) for k, v in RB["chains"].items()}

        def run(c):
            out = {}
            got = result(lambda: out.setdefault("r", check_repo_key(chains[c["chain"]], RB["project"], c["machine"], c["offer"])))
            return out["r"] if got == "ok" else got

        self.each("repo_bindings", ((c["name"], run(c), c["answer"] if c["expect"] == "ok" else c["expect"]) for c in RB["lookups"]))

        def fp(c):
            out = {}
            got = result(lambda: out.setdefault("r", repo_key_fp(self.F["ids"]["fleet"], c["project"], c["machine"], unb64(c["key"]))))
            return out["r"] if got == "ok" else got

        self.each("repo_fingerprints", ((c["name"], fp(c), c["fp"] if c["expect"] == "ok" else c["expect"]) for c in RB["fingerprints"]))

    def test_zz_every_case_ran(self):
        """(named to run last in the class) the JavaScript checker's count of cases, all of them run here"""
        groups = ["canonical", "base64url", "ids", "ed25519", "chain", "service_keys", "lease_chain", "lease_keys", "lease_requests", "leases", "fence_acks", "envelopes", "grants", "grant_acks", "host_ops", "approvals",
                  "transfer_receipts", "transfer_hosts", "bound_records", "browser_sessions", "host_candidates", "usable_candidates", "dial_allowed", "host_messages", "network_pairs", "fleet_heads", "freshness", "repo_bindings", "repo_fingerprints", "repo_keys", "repo_offers"]
        missing = [g for g in groups if g not in Cases.ran]
        if missing:
            self.skipTest(f"run alone: {missing} not run")
        self.assertEqual(sum(Cases.ran[g] for g in groups), COUNTS["fleet"])


class HpkeVector(unittest.TestCase):
    """RFC 9180's known-answer vector for this suite: both key pairs, enc, and every encryption in sequence."""

    def test_vector(self):
        V = load("hpke-x25519-sha256-aes256gcm.json")["vector"]
        h = bytes.fromhex
        E, R = derive_key_pair(h(V["ikmE"])), derive_key_pair(h(V["ikmR"]))
        self.assertEqual(E.raw.hex(), V["pkEm"])
        self.assertEqual(R.raw.hex(), V["pkRm"])
        S, O = Sender(R.raw, h(V["info"]), E), Recipient(R, h(V["enc"]), h(V["info"]))
        self.assertEqual(S.enc.hex(), V["enc"])
        self.assertEqual(len(V["encryptions"]), 257)
        for i, e in enumerate(V["encryptions"]):
            with self.subTest(encryption=i):
                self.assertEqual(S.seal(h(e["aad"]), h(e["pt"])).hex(), e["ct"])
                self.assertEqual(O.open(h(e["aad"]), h(e["ct"])).hex(), e["pt"])
        # (a refused open leaves the sequence where it was)
        e0, e1 = V["encryptions"][0], V["encryptions"][1]
        O2 = Recipient(R, h(V["enc"]), h(V["info"]))
        self.assertEqual(O2.open(h(e0["aad"]), h(e0["ct"])).hex(), e0["pt"])
        self.assertEqual(result(lambda: O2.open(h(e0["aad"]), h(e0["ct"]))), "bad_form")
        self.assertEqual(O2.open(h(e1["aad"]), h(e1["ct"])).hex(), e1["pt"])
        # every exported secret, from both sides and single-shot
        self.assertEqual(len(V["exports"]), 3)
        for i, x in enumerate(V["exports"]):
            with self.subTest(export=i):
                c = h(x["exporter_context"])
                self.assertEqual(S.export(c, x["L"]).hex(), x["exported_value"])
                self.assertEqual(O.export(c, x["L"]).hex(), x["exported_value"])
                self.assertEqual(send_export(R.raw, h(V["info"]), c, x["L"], E), (h(V["enc"]), h(x["exported_value"])))
                self.assertEqual(receive_export(R, h(V["enc"]), h(V["info"]), c, x["L"]).hex(), x["exported_value"])
        # every block of long outputs, against HKDF-Expand written out here over the standard library's HMAC
        # (independent of the module's own expand), from the vector's exporter_secret; the last block on its own too
        def expected(ctx, L):
            info = L.to_bytes(2, "big") + b"HPKE-v1HPKE" + bytes([0, 0x20, 0, 1, 0, 2]) + b"sec" + ctx
            t, out = b"", b""
            for i in range(1, (L + 31) // 32 + 1):
                t = std_hmac.digest(h(V["exporter_secret"]), t + info + bytes([i]), "sha256")
                out += t
            return out[:L]

        n = 0
        for L in (1, 31, 32, 33, 63, 64, 65, 8159, 8160):
            for c in (b"", b"TestContext", bytes([0xA5]) * 300):
                want = expected(c, L)
                for side, got in (("sender", S.export(c, L)), ("recipient", O.export(c, L)),
                                  ("send_export", send_export(R.raw, h(V["info"]), c, L, E)[1]),
                                  ("receive_export", receive_export(R, h(V["enc"]), h(V["info"]), c, L))):
                    with self.subTest(side=side, L=L, context=len(c)):
                        self.assertEqual(got, want)
                        self.assertEqual(got[-32:], want[-32:])
                    n += 1
        self.assertEqual(n, 9 * 3 * 4)
        for bad in (0, -1, 8161, 1.5, True, "32", None):
            self.assertEqual(result(lambda: S.export(b"", bad)), "bad_form", bad)
        self.assertEqual(result(lambda: O.export("pop", 32)), "bad_form")


class HpkeFixtures(Cases):
    @classmethod
    def setUpClass(cls):
        F = cls.F = load("fleet-hpke-fixtures.json")
        cls.ctx = {"aud": F["aud"], "fleet": F["ids"]["fleet"]}
        cls.chain = replay([enc(x) for x in F["chain"]], cls.ctx)
        cls.cert = verify_host_cert(enc(F["host_cert"]), {**cls.ctx, "chain": cls.chain})
        cls.enc_key = derive_key_pair(bytes.fromhex(F["host_enc_ikm"]))

    def test_key_ids(self):
        self.each("key_ids", ((c["name"], key_id(c["alg"], unb64(c["raw"], 32)), c["key_id"]) for c in self.F["key_ids"]))

    def test_packages(self):
        def run(c):
            x, out = c["ctx"], {}
            v = {
                **self.ctx, "chain": self.chain, "cert": self.cert, "host_revoked": lambda _: x["host_revoked"], "enc_key": self.enc_key,
                "current_gen": x["current_gen"], "grant": self.F["grant"], "now": x["now_ms"],
                "revoked": lambda p: p in x["revoked"], "opened": lambda p: p in x["opened"],
            }
            got = result(lambda: out.setdefault("r", verify_package(enc(c["bytes"]), v)))
            rows = [(c["name"], got, c["expect"])]
            if c.get("plaintext"):
                rows.append((c["name"] + ": its plaintext", out.get("r") and canon_text(out["r"]["plaintext"]), canon_text(c["plaintext"])))
            return rows

        self.each("packages", (row for c in self.F["packages"] for row in run(c)))

    def test_caps(self):
        def run(c):
            out = {}
            got = result(lambda: out.setdefault("p", open_cap(c["response"], {**c["ctx"], "now": c["ctx"]["now_ms"], "enc_key": self.enc_key})))
            rows = [(c["name"], got, c["expect"])]
            if c.get("token"):
                rows.append((c["name"] + ": its token", (out.get("p") or {}).get("token"), c["token"]))
            return rows

        self.each("caps", (row for c in self.F["caps"] for row in run(c)))

    def test_zz_every_case_ran(self):
        groups = ["key_ids", "packages", "caps"]
        missing = [g for g in groups if g not in Cases.ran]
        if missing:
            self.skipTest(f"run alone: {missing} not run")
        self.assertEqual(sum(Cases.ran[g] for g in groups), COUNTS["hpke"])


if __name__ == "__main__":
    unittest.main()
