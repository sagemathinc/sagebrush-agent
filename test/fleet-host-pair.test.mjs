// `sagebrush-agent host pair` (host pairing d2, d2r1, d3, d3r1, d3r2) against an in-process fake of the service's
// contract (auth's service d3 and d3r1): POST /host/pair, idempotent per (host, sign_key), verified by the core's own
// verifyRequest with gen 1 and the BODY's sign_key; POST /host/pair/result, verified with the pairing's STORED key
// (another key or host: not_found); the approved, expired and pending states; and the existing paged chain read. On a
// temporary root with the shared fixtures' honest chain; certificates sealed by the fixtures' native device.
import { AUDIENCES } from "../lib/fleet/envelope.mjs";
import assert from "node:assert/strict";
import fs, { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { b64, canonBytes, hostFingerprint, keyFromSeed, newId, refuse, replayChain, seal, unb64 } from "../lib/fleet/index.mjs";
import { verifyRequest } from "../lib/fleet/request.mjs";
import { parseChainTarget } from "../lib/fleet/core/chain-service.mjs";
import { classify, firstBoot, hostPaths, resetIdentity } from "../lib/fleet/host/identity.mjs";
import { realIo } from "../lib/fleet/host/store.mjs";
import * as PAIR from "../lib/fleet/host/pair.mjs";
import { showFingerprint } from "../lib/fleet/core/verify.mjs";
import { PAIRING, PAIR_ROUTE, realService, POLL_MS, RESULT_ROUTE, RESUME_HORIZON_MS, addPairing, fleetFp, normalizeFleetFp, pairCommand, readIntent } from "../lib/fleet/host/pair.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const F = JSON.parse(readFileSync(new URL("./fixtures/fleet-fixtures.json", import.meta.url), "utf8"));
const enc = (s) => new TextEncoder().encode(s);
const AUD = F.aud, FLEET = F.ids.fleet;
const N = keyFromSeed(Buffer.from(F.keys["device-native"].seed, "hex"));
const ENTRIES = F.objects.chain.map(enc);
const UID = process.getuid?.() ?? -1;
const machine = () => "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
const T0 = 1_800_000_000_000;
// the fixtures' fleet fingerprint, shown form (at load, so any row runs alone under --test-name-pattern)
const FP = (await import("../lib/fleet/index.mjs")).showFingerprint(await (await import("../lib/fleet/index.mjs")).fleetFingerprint(FLEET, ENTRIES[0]));

/** A fake of the service's pairing contract. `clock.now()`: its wall clock (shared with the host's). */
function fakeService(clock, { pageSize = 256, fleet = FLEET, entries = ENTRIES, chainRate = null } = {}) {
  const byHost = new Map(), nonces = new Set(), log = [];
  const s = { log, byHost, dropReply: 0, failPair: 0, rateNext: 0, entries };
  const verify = (header, method, target, body, keyOf) => verifyRequest({ header, method, target, body }, {
    aud: AUD, now: clock.now(), hostKey: keyOf, currentGen: () => 1,
    consumeNonce: (h, n) => (nonces.has(`${h}/${n}`) ? false : (nonces.add(`${h}/${n}`), true)),
  });
  const ok = (json) => ({ status: 200, json });
  const no = (status, error) => ({ status, json: { error } });
  const code = () => Array.from({ length: 8 }, () => "abcdefghijklmnopqrstuvwxyz234567"[Math.floor(Math.random() * 32)]).join("");
  s.pair = async (origin, body, header) => {
    log.push("pair");
    if (s.failPair > 0) { s.failPair--; return { cls: "network" }; }
    assert.equal(origin, AUD);
    if (body.length > 4096) return no(400, "bad_form");
    const b = JSON.parse(Buffer.from(body).toString("utf8"));
    if (!/^[a-z0-9-]{1,32}$/.test(b.name)) return no(400, "bad_form");
    try { verify(header, "POST", PAIR_ROUTE, body, (h) => { if (h !== b.host) refuse("bad_signature"); return unb64(b.sign_key, 32); }); } catch (e) { return no(401, e.code); }
    if (b64(await hostFingerprint(b.host, unb64(b.sign_key, 32), unb64(b.enc_key, 32))) !== b.fingerprint) return no(400, "bad_form");
    let r = byHost.get(b.host);
    if (r && (r.sign_key !== b.sign_key || r.enc_key !== b.enc_key)) return no(400, "bad_form");
    if (!r) { r = { pairing: newId(), ...b, expires: clock.now() + 600_000, cert: null, expired: false }; byHost.set(b.host, r); }
    let out;
    if (r.cert) out = ok({ pairing: r.pairing, state: "approved" });
    else if (r.expired || clock.now() > r.expires) out = ok({ pairing: r.pairing, state: "expired" });
    else { r.code = code(); out = ok({ pairing: r.pairing, code: r.code, expires_at_ms: r.expires }); }
    if (s.dropReply > 0) { s.dropReply--; return { cls: "network" }; } // (created, then the reply lost)
    return out;
  };
  const byPairing = (id) => [...byHost.values()].find((r) => r.pairing === id);
  s.result = async (origin, body, header) => {
    log.push("result");
    const b = JSON.parse(Buffer.from(body).toString("utf8"));
    const r = byPairing(b.pairing);
    if (!r) return no(404, "not_found");
    try { verify(header, "POST", RESULT_ROUTE, body, (h) => { if (h !== r.host) refuse("not_found"); return unb64(r.sign_key, 32); }); } catch (e) { return no(e.code === "not_found" ? 404 : 401, e.code); }
    if (s.rateNext > 0) { s.rateNext--; return no(429, "rate"); }
    if (r.cert) return ok({ state: "approved", fleet, cert: b64(r.cert) });
    if (r.expired || clock.now() > r.expires) return ok({ state: "expired" });
    return ok({ state: "pending" });
  };
  const served = []; // (the chain route's rate bucket, as the service's: `chainRate.limit` pages per window, then 429 rate)
  s.chainPage = async (origin, target, header) => {
    log.push("chain");
    const known = [...byHost.values()].find((r) => r.cert);
    try { verify(header, "GET", target, new Uint8Array(0), (h) => { if (!known || h !== known.host) refuse("unknown_host"); return unb64(known.sign_key, 32); }); } catch { return { cls: "status" }; }
    if (chainRate) {
      while (served.length && served[0] <= clock.now() - chainRate.windowMs) served.shift();
      if (served.length >= chainRate.limit) { log.push("rate"); return { status: 429, json: { error: "rate", retry_after_s: chainRate.retryAfterS ?? Math.ceil(chainRate.windowMs / 1000) } }; }
      served.push(clock.now());
    }
    const after = parseChainTarget(target);
    const page = s.entries.slice(after + 1, after + 1 + pageSize).map((e) => Buffer.from(e).toString("utf8"));
    return { bytes: canonBytes({ entries: page, head: s.entries.length - 1 }) };
  };
  /** The app's approval: a certificate for the pairing's host and keys (or `o`'s), sealed by the native device. */
  s.approve = async (host, o = {}) => {
    const r = byHost.get(host);
    const chain = await replayChain(ENTRIES, { aud: AUD, fleet: FLEET });
    const signRaw = unb64(o.sign_key ?? r.sign_key, 32), encRaw = unb64(o.enc_key ?? r.enc_key, 32), id = o.host ?? r.host;
    const body = { fleet: FLEET, aud: AUD, chain_seq: chain.seq, host: id, sign_key: b64(signRaw), enc_key: b64(encRaw),
      fingerprint: b64(await hostFingerprint(id, signRaw, encRaw)), name: r.name, at_ms: clock.now() };
    r.cert = seal("sb.host-cert.v1", { kind: "device", id: F.ids.device_native, alg: "ed25519", key: N.key }, body, N);
  };
  s.only = () => { assert.equal(byHost.size, 1, "one pairing at the service"); return [...byHost.values()][0]; };
  return s;
}

/** A FRESH host on a temporary root, and a run of `host pair` against `svc`. */
function setup(o = {}) {
  const root = tmpDir("sb-pair-");
  mkdirSync(join(root, "var/lib/sagebrush"), { recursive: true, mode: 0o755 });
  const p = hostPaths(root);
  firstBoot(p, { machineId: machine, brokerUid: UID });
  const clock = { t: T0, now() { return this.t; } };
  const svc = fakeService(clock, o);
  const out = [];
  const tty = { write: (s) => out.push(s), ask: async () => o.answer ?? null, close: () => {} };
  const writes = [];
  const run = (argv = ["--fleet", FP, "--service", AUD], extra = {}) => pairCommand(argv, {
    uid: () => UID, rootUid: UID, paths: p, tty, service: svc, now: () => clock.now(),
    lock: async () => ({ release() {}, held: () => true }),
    classify: (pp) => classify(pp, { machineId: machine, brokerUid: UID, rootUid: UID }),
    sleep: async (ms) => { clock.t += ms; await (extra.onSleep ?? (() => {}))(); },
    ...extra,
    // (pairCommand's seam is `write`; a test's own `pairWrite` replaces the real one, both counted)
    write: async (...a) => { writes.push(1); return (extra.pairWrite ?? (await import("../lib/fleet/host/identity.mjs")).pairWrite)(...a); },
  });
  const intent = () => readIntent(p.identity, { uid: UID });
  const intentBytes = () => (existsSync(join(p.identity, PAIRING)) ? readFileSync(join(p.identity, PAIRING)) : null);
  const state = async () => (await classify(p, { machineId: machine, brokerUid: UID, rootUid: UID })).state;
  const identityFiles = () => (existsSync(p.identity) ? readdirSync(p.identity).sort() : []);
  return { root, p, clock, svc, out, run, intent, intentBytes, state, identityFiles, writes };
}
/** Approve at the poll after the request: the newest pairing (the attempt under way). */
const approveSoon = (h) => async () => { const r = [...h.svc.byHost.values()].at(-1); if (r && !r.cert) await h.svc.approve(r.host); };

test("the fixtures' fleet fingerprint, normalized: any case, dashes and spaces; anything else is no fingerprint", async () => {
  assert.equal(await fleetFp(FLEET, ENTRIES[0]), FP.replace(/-/g, ""));
  assert.equal(normalizeFleetFp(FP.toUpperCase().replace(/-/g, " ")), FP.replace(/-/g, ""));
  for (const bad of ["", "abc", `${FP}a`, FP.replace(/^./, "1"), null, undefined, 7]) assert.equal(normalizeFleetFp(bad), null, String(bad));
});

test("the happy path, FRESH to PAIRED: the intent before the request, the code and fingerprint only on the terminal, the chain fetched and checked, the identity written, the intent removed", async () => {
  const h = setup({ pageSize: 2 });
  let sawIntentBeforePair = false;
  const pair = h.svc.pair;
  h.svc.pair = async (...a) => { sawIntentBeforePair = h.intent() !== null; return pair(...a); };
  const r = await h.run(undefined, { onSleep: approveSoon(h) });
  assert.deepEqual(r, { code: 0, line: { v: 1, paired: true } });
  assert.ok(sawIntentBeforePair, "the intent is durable before the first request");
  assert.equal(await h.state(), "PAIRED");
  assert.equal(h.intentBytes(), null, "the intent removed after pairWrite");
  const shown = h.out.join("");
  const rec = h.svc.only();
  assert.ok(shown.includes(`${rec.code.slice(0, 4)}-${rec.code.slice(4)}`), "the code on the terminal");
  assert.match(shown, /This host's fingerprint: [a-z2-7]{4}(-[a-z2-7]{4}){4}/);
  assert.ok(!JSON.stringify(r.line).includes(rec.code), "never in the line");
  assert.deepEqual(h.svc.log.filter((x) => x === "chain").length, 3, "6 entries in pages of 2");
});

test("option B: the anchor comes before any request; none, or a malformed one, is bad_form with nothing sent or written", async () => {
  for (const [argv, answer] of [[["--service", AUD], null], [["--service", AUD], "not-a-fingerprint"], [["--fleet", "abc", "--service", AUD], null]]) {
    const h = setup({ answer });
    const r = await h.run(argv);
    assert.deepEqual(r.line, { v: 1, refused: "bad_form" }, JSON.stringify(argv));
    assert.deepEqual(h.svc.log, [], "nothing sent");
    assert.equal(h.intentBytes(), null, "nothing written");
  }
  // Asked on the terminal when --fleet is absent.
  const h = setup({ answer: FP.toUpperCase() });
  const r = await h.run(["--service", AUD], { onSleep: approveSoon(h) });
  assert.equal(r.code, 0);
});

test("a fetched genesis whose fingerprint isn't the one given: not_granted, pairWrite never called, the identity untouched", async () => {
  const other = FP.replace(/^a/, "b") === FP ? FP.replace(/^./, "a") : FP.replace(/^./, (c) => (c === "a" ? "b" : "a"));
  const h = setup();
  const r = await h.run(["--fleet", other, "--service", AUD], { onSleep: approveSoon(h) });
  assert.deepEqual(r.line, { v: 1, refused: "not_granted" });
  assert.equal(h.writes.length, 0, "pairWrite never reached");
  assert.equal(await h.state(), "FRESH");
  assert.deepEqual(h.identityFiles(), [PAIRING], "only the intent (kept: its pairing lives)");
});

test("d3: a crash before the create, or after it with the reply lost, or during the POST: the resume re-POSTs and gets the SAME pairing (one at the service), same host and anchor", async () => {
  for (const how of ["before", "lost", "signal"]) {
    const h = setup();
    const ac = new AbortController();
    if (how === "before") h.svc.failPair = 1;
    if (how === "lost") h.svc.dropReply = 1;
    const first = await h.run(undefined, how === "signal" ? { signal: ac.signal, onSleep: () => ac.abort() } : {});
    assert.equal(first.code, 1, how);
    const x1 = h.intent();
    assert.ok(x1 !== null, `${how}: the intent kept`);
    const firstCode = h.svc.byHost.size ? h.svc.only().code : null;
    const r = await h.run(undefined, { onSleep: approveSoon(h) });
    assert.equal(r.code, 0, `${how}: ${JSON.stringify(r)}`);
    const rec = h.svc.only();
    assert.equal(rec.host, x1.host, `${how}: the same host id`);
    if (how === "lost") assert.notEqual(rec.code, firstCode, "a new code for the same pairing");
  }
});

test("d3/d3r3: a resume with the pairing recorded re-POSTs it first (idempotent: the same pairing), then polls; approval while stopped, resumed after more than 10 minutes (within the horizon), completes", async () => {
  const h = setup();
  const ac = new AbortController();
  const first = await h.run(undefined, { signal: ac.signal, onSleep: () => ac.abort() });
  assert.deepEqual(first.line, { v: 1, refused: "outcome_unknown" });
  const x = h.intent();
  assert.ok(x.pairing);
  await h.svc.approve(x.host);
  h.clock.t += 3 * 60 * 60 * 1000; // (3 hours later: past the 10-minute approval window, inside the horizon)
  h.svc.log.length = 0;
  const r = await h.run();
  assert.equal(r.code, 0);
  assert.deepEqual(h.svc.log.slice(0, 2), ["pair", "result"], "re-requested (the same pairing, approved), then polled");
  assert.equal(await h.state(), "PAIRED");
});

test("d2r1 §B: on resume the record is THE anchor: without --fleet it's used; a different --fleet or --service is not_granted with nothing done", async () => {
  const h = setup();
  h.svc.failPair = 1;
  await h.run();
  const before = h.intentBytes();
  const other = `${FP.slice(0, -1)}${FP.endsWith("a") ? "b" : "a"}`;
  for (const argv of [["--fleet", other], ["--fleet", FP, "--service", "https://sagebrush.space"]]) {
    h.svc.log.length = 0;
    const r = await h.run(argv);
    assert.deepEqual(r.line, { v: 1, refused: "not_granted" }, JSON.stringify(argv));
    assert.deepEqual(h.svc.log, [], "no request");
    assert.deepEqual(h.intentBytes(), before, "the record byte-identical");
  }
  const r = await h.run([], { onSleep: approveSoon(h) });
  assert.equal(r.code, 0, "the persisted anchor and service used");
});

test("expired: by the poll, or by a re-POST: reported pairing_expired, the record removed, no second request in that invocation; a rerun is a new attempt with a new host id", async () => {
  // The poll answers expired.
  const h = setup();
  const r = await h.run(undefined, { onSleep: () => { h.clock.t += 600_000; } });
  assert.deepEqual(r.line, { v: 1, refused: "pairing_expired" });
  assert.equal(h.intentBytes(), null);
  assert.equal(h.svc.log.filter((x) => x === "pair").length, 1, "no new attempt in the same invocation");
  // A re-POST answered expired (the reply of the first create lost, then the approval window passed).
  const g = setup();
  g.svc.dropReply = 1;
  await g.run();
  const old = g.intent().host;
  g.clock.t += 600_001;
  g.svc.log.length = 0;
  const r2 = await g.run();
  assert.deepEqual(r2.line, { v: 1, refused: "pairing_expired" });
  assert.deepEqual(g.svc.log, ["pair"], "one re-POST, nothing more");
  assert.equal(g.intentBytes(), null);
  const r3 = await g.run(undefined, { onSleep: approveSoon(g) });
  assert.equal(r3.code, 0);
  assert.equal(g.svc.byHost.size, 2, "the rerun is a new pairing");
  assert.ok(![...g.svc.byHost.values()].find((x) => x.cert && x.host === old), "under a NEW host id");
});

test("d3r2: the resume horizon, exactly 7 days and 7 days + 1 ms, with and without a saved pairing; a backwards clock is past it; nothing is sent past it", async () => {
  for (const saved of [false, true]) {
    for (const [dt, past] of [[RESUME_HORIZON_MS, false], [RESUME_HORIZON_MS + 1, true], [-1, true]]) {
      const h = setup();
      const ac = new AbortController();
      if (saved) await h.run(undefined, { signal: ac.signal, onSleep: () => ac.abort() }); else { h.svc.failPair = 1; await h.run(); }
      const x = h.intent();
      assert.equal(Object.hasOwn(x, "pairing"), saved);
      if (saved) await h.svc.approve(x.host);
      h.clock.t = x.created_ms + dt;
      h.svc.log.length = 0;
      // (within the horizon the approval window is long past: a saved pairing is approved; an unsaved one re-POSTs and is expired)
      const r = await h.run();
      const what = `saved=${saved} dt=${dt}`;
      if (past) {
        assert.deepEqual(r.line, { v: 1, refused: "pairing_expired" }, what);
        assert.deepEqual(h.svc.log, [], `${what}: no request of any kind`);
        assert.equal(h.intentBytes(), null, what);
      } else {
        assert.ok(h.svc.log.length > 0, `${what}: resumed`);
        assert.equal(h.svc.log[0], "pair", what); // (d3r3: a resume always re-POSTs first, saved pairing or not)
      }
    }
  }
});

test("the intent's fields are immutable: the rewrite that adds the pairing refuses a changed record, and a second intent never replaces the first", async () => {
  const h = setup();
  h.svc.failPair = 1;
  await h.run();
  const x = h.intent();
  for (const k of ["host", "host_fp", "origin", "fleet_fp", "created_ms"]) {
    const changed = { ...x, [k]: k === "created_ms" ? x.created_ms + 1 : k === "origin" ? "https://sagebrush.space" : k === "fleet_fp" ? "a".repeat(20) : k === "host" ? newId() : "x" };
    assert.throws(() => addPairing(h.p.identity, changed, newId(), { uid: UID }), (e) => e.code === "not_granted", k);
  }
  const { writeIntent } = await import("../lib/fleet/host/pair.mjs");
  assert.throws(() => writeIntent(h.p.identity, { ...x, host: newId() }), (e) => e.code === "in_progress");
  assert.deepEqual(h.intent(), x);
});

test("not_found from the poll (the service forgot the pairing): reported, the record removed", async () => {
  const h = setup();
  const r = await h.run(undefined, { onSleep: () => { h.svc.byHost.clear(); } });
  assert.deepEqual(r.line, { v: 1, refused: "not_found" });
  assert.equal(h.intentBytes(), null);
});

test("a rate refusal or a transport failure while polling is waited out; the pairing completes", async () => {
  const h = setup();
  h.svc.rateNext = 2;
  let n = 0;
  const result = h.svc.result;
  h.svc.result = async (...a) => (++n === 2 ? { cls: "timeout" } : result(...a));
  const r = await h.run(undefined, { onSleep: async () => { if (n >= 4) await approveSoon(h)(); } });
  assert.equal(r.code, 0);
});

test("a certificate for another host id, or for other keys: not_granted, nothing written", async () => {
  for (const o of [{ host: newId() }, { sign_key: b64(keyFromSeed(new Uint8Array(32).fill(9)).raw) }]) {
    const h = setup();
    const r = await h.run(undefined, { onSleep: async () => { const rec = [...h.svc.byHost.values()][0]; if (!rec.cert) await h.svc.approve(rec.host, o); } });
    assert.deepEqual(r.line, { v: 1, refused: "not_granted" }, JSON.stringify(Object.keys(o)));
    assert.equal(await h.state(), "FRESH");
  }
});

test("the host's keys changed since the attempt began (a reset): the intent can't resume; pairing_expired, removed, nothing sent", async () => {
  const h = setup();
  h.svc.failPair = 1;
  await h.run();
  const x = h.intent();
  const { writeFileSync } = await import("node:fs");
  writeFileSync(join(h.p.identity, PAIRING), JSON.stringify({ ...x, host_fp: b64(new Uint8Array(32)) }) + "\n", { mode: 0o600 });
  h.svc.log.length = 0;
  const r = await h.run();
  assert.deepEqual(r.line, { v: 1, refused: "pairing_expired" });
  assert.deepEqual(h.svc.log, []);
  assert.equal(h.intentBytes(), null);
});

test("refusals with nothing sent or written: not root, no terminal, the lock held, PAIRED, CLONE", async () => {
  const cases = {
    "not root": { uid: () => UID + 1, want: "not_granted" },
    "no terminal": { tty: null, want: "not_granted" },
    "the lock held": { lock: async () => { throw Object.assign(new Error("busy"), { code: "in_progress", busy: true }); }, want: "in_progress" },
    PAIRED: { classify: async () => ({ state: "PAIRED" }), want: "in_progress" },
    CLONE: { classify: async () => ({ state: "CLONE" }), want: "not_granted" },
    REVOKED: { classify: async () => ({ state: "REVOKED" }), want: "not_granted" },
  };
  for (const [what, { want, ...extra }] of Object.entries(cases)) {
    const h = setup();
    const r = await h.run(undefined, extra);
    assert.deepEqual(r.line, { v: 1, refused: want }, what);
    assert.deepEqual(h.svc.log, [], `${what}: nothing sent`);
    assert.equal(h.intentBytes(), null, `${what}: nothing written`);
  }
});

test("usage: unknown or repeated flags", async () => {
  for (const argv of [["--bogus", "x"], ["--fleet"], ["--fleet", "a", "--fleet", "b"]]) {
    const r = await pairCommand(argv, {});
    assert.equal(r.code, 2, JSON.stringify(argv));
  }
  assert.equal(POLL_MS, 5000);
});

// ---- review fixes: the supervisor's own classify inputs; a code never shown; a first write interrupted

test("the real classify inputs: the broker account's uid and the machine-id file's exact text (with its newline): a normal first-booted host pairs, never BROKEN or CLONE", async () => {
  const h = setup();
  assert.equal(machine().endsWith("\n"), true, "(a real /etc/machine-id ends with a newline)");
  // no classify seam: pair's own classify, from the brokerAccount and machineId seams
  const r = await h.run(undefined, { classify: undefined, brokerAccount: () => ({ uid: UID, gid: UID }), machineId: machine, onSleep: approveSoon(h) });
  assert.equal(r.code, 0, JSON.stringify(r));
  assert.equal(await h.state(), "PAIRED");
  // and the refusals: no broker account, a broker uid of 0
  for (const broker of [() => null, () => ({ uid: 0, gid: 0 })]) {
    const g = setup();
    const r2 = await g.run(undefined, { classify: undefined, brokerAccount: broker, machineId: machine });
    assert.deepEqual(r2.line, { v: 1, refused: "not_granted" });
    assert.deepEqual(g.svc.log, [], "nothing sent");
  }
  // the uid classify checks the keys against is the broker's, not root's: another broker uid finds them not its own
  const o = setup();
  const r4 = await o.run(undefined, { classify: undefined, brokerAccount: () => ({ uid: UID + 1, gid: UID + 1 }), machineId: machine });
  assert.deepEqual(r4.line, { v: 1, refused: "not_granted" });
  assert.deepEqual(o.svc.log, [], "nothing sent");
  // a trimmed machine-id is not this host's: not FRESH, so no request
  const t = setup();
  const r3 = await t.run(undefined, { classify: undefined, brokerAccount: () => ({ uid: UID, gid: UID }), machineId: () => machine().trim() });
  assert.deepEqual(r3.line, { v: 1, refused: "not_granted" });
  assert.deepEqual(t.svc.log, [], "nothing sent");
});

test("d3r3: a first attempt interrupted after its pairing id is saved but before its code is shown: the rerun re-POSTs and shows a FRESH code for the same pairing", async () => {
  const h = setup();
  // the first attempt saves the pairing id, then dies before the code reaches the terminal
  let shown = false;
  const tty = { write: (s) => { if (/Pairing code/.test(s)) throw Object.assign(new Error("killed"), { code: "killed" }); if (/Pairing code/.test(s)) shown = true; }, ask: async () => null, close: () => {} };
  assert.deepEqual((await h.run(undefined, { tty })).line, { v: 1, refused: "outcome_unknown" });
  const x = h.intent();
  assert.ok(x?.pairing, "the pairing id was saved");
  assert.equal(shown, false, "its code was never shown");
  const firstCode = h.svc.byHost.get(x.host).code;
  h.svc.log.length = 0;
  const r = await h.run([], { onSleep: approveSoon(h) });
  assert.equal(r.code, 0);
  assert.equal(h.svc.log[0], "pair", "re-POSTed");
  const codes = h.out.join("").match(/Pairing code: ([a-z2-7]{4})-([a-z2-7]{4})/g) ?? [];
  assert.ok(codes.length >= 1, "a code was shown on the rerun");
  assert.notEqual(h.svc.byHost.get(x.host).code, firstCode, "a fresh code, the old one dead");
  assert.equal(h.intent()?.pairing ?? x.pairing, x.pairing, "the same pairing");
});

test("d3r3: the first intent is published whole: a crash after its temporary write leaves no pairing.json (the rerun starts fresh); a stale temporary is removed; it never replaces an attempt", async () => {
  const { writeIntent, INTENT_TMP } = await import("../lib/fleet/host/pair.mjs");
  const h = setup();
  mkdirSync(h.p.identity, { recursive: true, mode: 0o700 });
  const x = { v: 1, host: newId(), host_fp: b64(new Uint8Array(32).fill(4)), origin: AUD, fleet_fp: normalizeFleetFp(FP), created_ms: h.clock.now() };
  const fsx = { ...fs, linkSync: () => { throw Object.assign(new Error("crash"), { code: "EIO" }); } };
  assert.throws(() => writeIntent(h.p.identity, x, { fsx }), (e) => e.code === "EIO");
  assert.equal(existsSync(join(h.p.identity, PAIRING)), false, "no pairing.json: nothing partial to refuse later");
  writeFileSync(join(h.p.identity, INTENT_TMP), "{\"v\":1,", { mode: 0o600 }); // (a partial stale temporary)
  writeIntent(h.p.identity, x);
  assert.deepEqual(readIntent(h.p.identity, { uid: UID }), x, "written whole");
  assert.equal(existsSync(join(h.p.identity, INTENT_TMP)), false, "the temporary removed");
  assert.throws(() => writeIntent(h.p.identity, { ...x, host: newId() }), (e) => e.code === "in_progress");
  assert.deepEqual(readIntent(h.p.identity, { uid: UID }), x, "never replaced");
});

test("d3r3: a resume whose re-POST answers with another pairing than the saved one refuses outcome_unknown and keeps the attempt", async () => {
  const h = setup();
  const tty = { write: (s) => { if (/Pairing code/.test(s)) throw new Error("killed"); }, ask: async () => null, close: () => {} };
  await h.run(undefined, { tty });
  const x = h.intent();
  assert.ok(x?.pairing);
  h.svc.byHost.get(x.host).pairing = newId(); // (the service's record now another pairing)
  h.svc.log.length = 0;
  const r = await h.run([]);
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.deepEqual(h.svc.log, ["pair"], "no poll of either pairing");
  assert.deepEqual(h.intent(), x, "the attempt kept");
});

test("d3r4: the ownership lock lost while polling: outcome_unknown, nothing of the identity written, the attempt kept; the rerun under a held lock pairs", async () => {
  const h = setup();
  let held = true;
  const lock = async () => ({ release() {}, held: () => held });
  const r = await h.run(undefined, { lock, onSleep: async () => { await approveSoon(h)(); held = false; } });
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(h.writes.length, 0, "no pairWrite");
  assert.deepEqual(h.identityFiles(), [PAIRING], "only the intent in the identity directory");
  const x = h.intent();
  assert.ok(x?.pairing, "the attempt kept, with its pairing");
  assert.equal(await h.state(), "FRESH");
  const again = await h.run([]);
  assert.deepEqual(again.line, { v: 1, paired: true });
  assert.equal(await h.state(), "PAIRED");
  assert.equal(h.intentBytes(), null);
});

test("d3r4: a lock missing held(), or lost before the first intent: outcome_unknown, nothing sent or written", async () => {
  for (const lock of [async () => ({ release() {} }), async () => ({ release() {}, held: () => false })]) {
    const h = setup();
    const r = await h.run(undefined, { lock });
    assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
    assert.deepEqual(h.svc.log, []);
    assert.equal(h.intentBytes(), null);
  }
});

test("d3r4: the lock lost during the identity's write: outcome_unknown, the intent kept; the rerun reconciles (paired, the intent removed, nothing sent)", async () => {
  const h = setup();
  let held = true;
  const lock = async () => ({ release() {}, held: () => held });
  const real = (await import("../lib/fleet/host/identity.mjs")).pairWrite;
  const r = await h.run(undefined, { lock, onSleep: approveSoon(h), pairWrite: async (...a) => { const c = await real(...a); held = false; return c; } });
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(await h.state(), "PAIRED");
  assert.ok(h.intent(), "the intent kept");
  h.svc.log.length = 0;
  const again = await h.run([]);
  assert.deepEqual(again.line, { v: 1, paired: true });
  assert.deepEqual(h.svc.log, [], "nothing sent");
  assert.equal(h.intentBytes(), null, "the intent removed");
});

test("d3r4: a crash after the identity's commit, before the intent's removal: the rerun reports paired and removes the intent; an intent of another host id stays in_progress", async () => {
  const h = setup();
  const real = (await import("../lib/fleet/host/identity.mjs")).pairWrite;
  const r = await h.run(undefined, { onSleep: approveSoon(h), pairWrite: async (...a) => { await real(...a); throw new Error("crash"); } });
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(await h.state(), "PAIRED");
  const x = h.intent();
  assert.ok(x);
  // Another attempt's intent (another host id) is not this identity's: still in_progress, kept.
  const bytes = h.intentBytes();
  writeFileSync(join(h.p.identity, PAIRING), JSON.stringify({ ...x, host: newId() }) + "\n", { mode: 0o600 });
  assert.deepEqual((await h.run([])).line, { v: 1, refused: "in_progress" });
  assert.ok(h.intentBytes(), "kept");
  writeFileSync(join(h.p.identity, PAIRING), bytes, { mode: 0o600 });
  h.svc.log.length = 0;
  const again = await h.run([]);
  assert.deepEqual(again.line, { v: 1, paired: true });
  assert.deepEqual(h.svc.log, [], "nothing sent");
  assert.equal(h.intentBytes(), null, "the intent removed");
  assert.deepEqual((await h.run([])).line, { v: 1, refused: "in_progress" }, "then already paired");
});

// ---- SEC A and B at 3da46299: every removal under the lock, of this attempt only; the chain bounded as a whole

/** An attempt left on disk with its pairing id (the run killed as its code was shown). */
async function leftAttempt(h) {
  const tty = { write: (s) => { if (/Pairing code/.test(s)) throw new Error("killed"); }, ask: async () => null, close: () => {} };
  await h.run(undefined, { tty });
  const x = h.intent();
  assert.ok(x?.pairing);
  return x;
}

test("d3r5: each of the five cleanup paths with the lock lost: outcome_unknown, the intent NOT removed", async () => {
  const lost = { lock: async () => ({ release() {}, held: () => false }) };
  // (a lock lost only once the run is under way: held for the intent's first write and pairing id, then gone)
  const lostLater = (h, when) => { let held = true; when(() => { held = false; }); return async () => ({ release() {}, held: () => held }); };
  const cases = {
    "past the resume horizon": async (h) => { await leftAttempt(h); h.clock.t += RESUME_HORIZON_MS + 1; return h.run([], lost); },
    "a backwards clock": async (h) => { await leftAttempt(h); h.clock.t -= 1; return h.run([], lost); },
    "the keys changed": async (h) => {
      const x = await leftAttempt(h);
      writeFileSync(join(h.p.identity, PAIRING), JSON.stringify({ ...x, host_fp: b64(new Uint8Array(32)) }) + "\n", { mode: 0o600 });
      return h.run([], lost);
    },
    "an expired re-POST": async (h) => {
      const x = await leftAttempt(h);
      h.svc.byHost.get(x.host).expired = true;
      let drop;
      const lock = lostLater(h, (f) => { drop = f; });
      const pair = h.svc.pair;
      h.svc.pair = async (...a) => { const r = await pair(...a); drop(); return r; };
      return h.run([], { lock });
    },
    "an expired poll": async (h) => {
      let drop;
      const lock = lostLater(h, (f) => { drop = f; });
      return h.run(undefined, { lock, onSleep: async () => { h.svc.only().expired = true; drop(); } });
    },
    "not_found from the poll": async (h) => {
      let drop;
      const lock = lostLater(h, (f) => { drop = f; });
      return h.run(undefined, { lock, onSleep: async () => { h.svc.byHost.clear(); drop(); } });
    },
  };
  for (const [what, go] of Object.entries(cases)) {
    const h = setup();
    const r = await go(h);
    assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" }, what);
    assert.ok(h.intentBytes(), `${what}: the intent kept`);
    assert.equal(h.writes.length, 0, `${what}: nothing of the identity written`);
  }
});

test("d3r5: a cleanup never removes another attempt's intent (a new owner's, written since): not_granted, that intent untouched", async () => {
  const h = setup();
  const x = await leftAttempt(h);
  // (the intent replaced since this run read it: the removal reads it again first, and never reaches the unlink)
  const other = JSON.stringify({ ...x, host: newId() }) + "\n";
  const fsx = { ...fs, unlinkSync: () => { throw new Error("unreached"); } };
  const { removeIntent } = await import("../lib/fleet/host/pair.mjs");
  writeFileSync(join(h.p.identity, PAIRING), other, { mode: 0o600 });
  assert.throws(() => removeIntent(h.p.identity, x, { owned: () => {}, uid: UID, fsx }), (e) => e.code === "not_granted");
  assert.equal(h.intentBytes().toString(), other, "the other attempt's intent untouched");
  assert.throws(() => removeIntent(h.p.identity, x, { uid: UID }), (e) => e.code === "outcome_unknown", "no ownership given: refused");
  assert.throws(() => removeIntent(h.p.identity, JSON.parse(other), { owned: () => { refuse("outcome_unknown"); }, uid: UID }), (e) => e.code === "outcome_unknown");
  assert.equal(h.intentBytes().toString(), other, "still untouched");
  removeIntent(h.p.identity, JSON.parse(other), { owned: () => {}, uid: UID });
  assert.equal(h.intentBytes(), null, "its own attempt removes it");
});

test("d3r5: the chain's genesis is checked on the FIRST page: a wrong anchor reads one page only, nothing written", async () => {
  const h = setup({ pageSize: 1 });
  const wrong = "aaaa-aaaa-aaaa-aaaa-aaaa";
  const r = await h.run(["--fleet", wrong, "--service", AUD], { onSleep: approveSoon(h) });
  assert.deepEqual(r.line, { v: 1, refused: "not_granted" });
  assert.equal(h.svc.log.filter((x) => x === "chain").length, 1, "one page read");
  assert.equal(h.writes.length, 0);
});

test("d3r5: the chain's budget, as a whole: entries (the service's head included) and bytes, each exact passes and one over refuses limit; many small pages count the same", async () => {
  const n = ENTRIES.length;
  // the bytes of the chain as pages of one entry each, measured on a run with no budget
  const probe = setup({ pageSize: 1 });
  let total = 0;
  const page = probe.svc.chainPage;
  probe.svc.chainPage = async (...a) => { const r = await page(...a); total += r.bytes.length; return r; };
  assert.deepEqual((await probe.run(undefined, { onSleep: approveSoon(probe) })).line, { v: 1, paired: true });
  assert.ok(total > 0 && probe.svc.log.filter((x) => x === "chain").length === n, "one page per entry");
  const cases = [[{ entries: n, bytes: total }, { v: 1, paired: true }], [{ entries: n - 1, bytes: total }, { v: 1, refused: "limit" }],
    [{ entries: n, bytes: total - 1 }, { v: 1, refused: "limit" }]];
  for (const [chainBudget, want] of cases) {
    const h = setup({ pageSize: 1 });
    const r = await h.run(undefined, { onSleep: approveSoon(h), chainBudget });
    assert.deepEqual(r.line, want, JSON.stringify(chainBudget));
    if (want.refused) assert.equal(h.writes.length, 0);
  }
  // a service claiming a head past the budget is refused at its first page, before reading on
  const h = setup({ pageSize: 1 });
  const p1 = h.svc.chainPage;
  h.svc.chainPage = async (o, t, hd) => { const r = await p1(o, t, hd); const v = JSON.parse(Buffer.from(r.bytes).toString("utf8")); return { bytes: canonBytes({ ...v, head: 1_000_000 }) }; };
  const r = await h.run(undefined, { onSleep: approveSoon(h) });
  assert.deepEqual(r.line, { v: 1, refused: "limit" });
  assert.equal(h.svc.log.filter((x) => x === "chain").length, 1);
});

// ---- d3r6: a second interruption, a pin rolled back, ownership lost inside the writer, a reply saved unchecked, the
// anchor checked after a write

/** The real pairWrite with a crash before its k-th filesystem effect (a temporary's creation, a rename, a mkdir, an
 *  unlink, an rmdir): the process gone at that boundary. `effects` counts them (a run that got past them all). */
async function crashingWrite(k, effects = { n: 0 }) {
  const real = (await import("../lib/fleet/host/identity.mjs")).pairWrite;
  return async (paths, data, opts) => {
    effects.n = 0;
    const step = () => { if (++effects.n === k) throw Object.assign(new Error("crash"), { code: "crash" }); };
    const io = { ...realIo, open: (q, f, m) => { if (f === "w") step(); return realIo.open(q, f, m); }, rename: (a, b) => { step(); return realIo.rename(a, b); } };
    const fsx = { ...fs, mkdirSync: (...a) => { step(); return fs.mkdirSync(...a); }, unlinkSync: (...a) => { step(); return fs.unlinkSync(...a); }, rmdirSync: (...a) => { step(); return fs.rmdirSync(...a); } };
    return real(paths, data, { ...opts, io, fsx });
  };
}
/** The fixtures' chain and one more entry (seq 6, a policy entry by the native device): a chain grown since. */
async function longerChain() {
  const st = await replayChain(ENTRIES, { aud: AUD, fleet: FLEET });
  const body = { fleet: FLEET, aud: AUD, seq: 6, prev: st.head, op: "policy", at_ms: T0, auth_time_ms: T0, policy: { require_native_for_widening: false } };
  return [...ENTRIES, seal("sb.device-chain.v1", { kind: "device", id: F.ids.device_native, alg: "ed25519", key: N.key }, body, N)];
}
const pinOf = (h) => JSON.parse(readFileSync(join(h.p.identity, "pin"), "utf8"));

test("a chain a newer client wrote to: pairing refuses it as unsupported_op (update), never as damage, and writes nothing", async () => {
  const st = await replayChain(ENTRIES, { aud: AUD, fleet: FLEET });
  const newer = seal("sb.device-chain.v1", { kind: "device", id: F.ids.device_native, alg: "ed25519", key: N.key },
    { fleet: FLEET, aud: AUD, seq: 6, prev: st.head, op: "promote", at_ms: T0, auth_time_ms: T0 }, N);
  const h = setup({ entries: [...ENTRIES, newer] });
  assert.deepEqual((await h.run(undefined, { onSleep: approveSoon(h) })).line, { v: 1, refused: "unsupported_op" });
  assert.equal(await h.state(), "FRESH", "no pin, no certificate");
});

test("d3r6: a crash at every boundary of the identity's write: never BROKEN, and the next run completes the same attempt", async () => {
  let paired = false;
  for (let k = 1; !paired; k++) {
    const h = setup();
    const effects = { n: 0 };
    const r = await h.run(undefined, { onSleep: approveSoon(h), pairWrite: await crashingWrite(k, effects) });
    if (r.code === 0) { paired = true; assert.ok(k > ENTRIES.length + 2, "every boundary was crossed"); break; }
    assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" }, `k=${k}`);
    const x = h.intent();
    assert.ok(x?.pairing, `k=${k}: the attempt kept`);
    assert.ok(["FRESH", "PAIRING", "PAIRED"].includes(await h.state()), `k=${k}: ${await h.state()}`);
    const again = await h.run([]);
    assert.deepEqual(again.line, { v: 1, paired: true }, `k=${k}`);
    assert.equal(await h.state(), "PAIRED", `k=${k}`);
    assert.equal(h.intentBytes(), null, `k=${k}: the intent removed`);
    assert.equal(h.svc.only().host, x.host, `k=${k}: the same attempt`);
  }
});

test("d3r6: interrupted after the pin (PAIRING), then the retry interrupted at every boundary of its own write (the same chain, or one grown since): the next run resumes the same approved attempt and pairs", async () => {
  const longer = await longerChain();
  for (const grown of [false, true]) {
    let done = false;
    for (let k2 = 1; !done; k2++) {
      const h = setup();
      // the first run: the pin saved, the certificate not
      const real = (await import("../lib/fleet/host/identity.mjs")).pairWrite;
      const noCert = async (paths, data, opts) => real(paths, data, { ...opts, io: { ...realIo, rename: (a, b) => { if (b.endsWith("host-cert")) throw new Error("crash"); return realIo.rename(a, b); } } });
      assert.deepEqual((await h.run(undefined, { onSleep: approveSoon(h), pairWrite: noCert })).line, { v: 1, refused: "outcome_unknown" });
      assert.equal(await h.state(), "PAIRING");
      const x = h.intent();
      if (grown) h.svc.entries = longer;
      const what = `grown=${grown} k2=${k2}`;
      const r = await h.run([], { pairWrite: await crashingWrite(k2) });
      if (r.code === 0) { done = true; assert.equal(await h.state(), "PAIRED", what); break; }
      assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" }, what);
      assert.ok(["PAIRING", "PAIRED"].includes(await h.state()), `${what}: ${await h.state()}`);
      assert.deepEqual(h.intent(), x, `${what}: the same attempt kept`);
      const again = await h.run([]);
      assert.deepEqual(again.line, { v: 1, paired: true }, what);
      assert.equal(await h.state(), "PAIRED", what);
      assert.equal(pinOf(h).seq, grown ? 6 : 5, what);
      assert.equal(h.intentBytes(), null, what);
    }
  }
});

test("d3r6: a saved pin never moves back: a retry whose chain ends below it (a valid chain, the certificate still verifying) is chain_fork, the pin kept at its sequence", async () => {
  const h = setup({ entries: await longerChain() });
  const real = (await import("../lib/fleet/host/identity.mjs")).pairWrite;
  const noCert = async (paths, data, opts) => real(paths, data, { ...opts, io: { ...realIo, rename: (a, b) => { if (b.endsWith("host-cert")) throw new Error("crash"); return realIo.rename(a, b); } } });
  assert.deepEqual((await h.run(undefined, { onSleep: approveSoon(h), pairWrite: noCert })).line, { v: 1, refused: "outcome_unknown" });
  assert.equal(await h.state(), "PAIRING");
  const saved = readFileSync(join(h.p.identity, "pin"));
  assert.equal(pinOf(h).seq, 6);
  h.svc.entries = ENTRIES; // (the service's chain now ends at 5)
  h.writes.length = 0;
  // the guard in the writer itself too: its own replay against the pin on disk
  for (const extra of [{}, { classify: async (pp) => ({ ...(await classify(pp, { machineId: machine, brokerUid: UID, rootUid: UID })), state: "FRESH" }) }]) {
    const r = await h.run([], extra);
    assert.deepEqual(r.line, { v: 1, refused: "chain_fork" }, JSON.stringify(Object.keys(extra)));
    assert.deepEqual(readFileSync(join(h.p.identity, "pin")), saved, "the pin byte-identical, at seq 6");
    assert.equal(await h.state(), "PAIRING");
    assert.ok(h.intent(), "the attempt kept");
  }
  h.svc.entries = await longerChain();
  assert.deepEqual((await h.run([])).line, { v: 1, paired: true }, "the chain through the pin pairs");
  assert.equal(pinOf(h).seq, 6);
});

test("d3r6: the ownership lock lost while the real writer verifies the chain, before its first write: outcome_unknown, the intent kept, no identity file published; the rerun pairs", async () => {
  const h = setup();
  let held = true;
  const lock = async () => ({ release() {}, held: () => held });
  const real = (await import("../lib/fleet/host/identity.mjs")).pairWrite;
  // (the writer runs to its first await, the chain's replay; the lock is lost there)
  const r = await h.run(undefined, { lock, onSleep: approveSoon(h), pairWrite: (...a) => { const p = real(...a); held = false; return p; } });
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(h.writes.length, 1, "the writer was reached");
  assert.deepEqual(h.identityFiles(), [PAIRING], "nothing published");
  assert.equal(await h.state(), "FRESH");
  assert.ok(h.intent()?.pairing, "the attempt kept");
  assert.deepEqual((await h.run([])).line, { v: 1, paired: true });
});

test("d3r6: a 200 create reply with another well-formed pairing id and an invalid state saves nothing: outcome_unknown, the pairing id unset; the valid retry polls and completes", async () => {
  const h = setup();
  const pair = h.svc.pair;
  let n = 0;
  h.svc.pair = async (...a) => { const r = await pair(...a); return ++n === 1 ? { status: 200, json: { pairing: newId(), state: "bogus" } } : r; };
  const r = await h.run();
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  const x = h.intent();
  assert.ok(x, "the attempt kept");
  assert.equal(Object.hasOwn(x, "pairing"), false, "no pairing id saved");
  await h.svc.approve(x.host);
  h.svc.log.length = 0;
  assert.deepEqual((await h.run([])).line, { v: 1, paired: true });
  assert.deepEqual(h.svc.log.slice(0, 2), ["pair", "result"], "re-POSTed, then polled");
  // every other malformed shape with a well-formed id: nothing saved either
  for (const json of [{ pairing: newId(), state: "approved", extra: 1 }, { pairing: newId(), code: "short", expires_at_ms: 1 }, { pairing: newId(), code: "abcdefgh", expires_at_ms: "1" }, { pairing: newId() }]) {
    const g = setup();
    g.svc.pair = async () => ({ status: 200, json });
    assert.deepEqual((await g.run()).line, { v: 1, refused: "outcome_unknown" }, JSON.stringify(json));
    assert.equal(Object.hasOwn(g.intent(), "pairing"), false, JSON.stringify(json));
  }
});

test("d3r6: the arguments are checked before any filesystem effect: a missing or malformed fleet fingerprint on a fresh host is bad_form, nothing sent, no identity directory made (a malformed --fleet takes no lock); nor with the lock lost before the first intent", async () => {
  const cases = [[["--fleet", "abc", "--service", AUD], null], [["--service", AUD], null], [["--service", AUD], "not-a-fingerprint"]];
  for (const [argv, answer] of cases) {
    const h = setup({ answer });
    assert.equal(existsSync(h.p.identity), false, "(a fresh host: no identity directory)");
    let locks = 0;
    const r = await h.run(argv, { lock: async () => { locks++; return { release() {}, held: () => true }; } });
    assert.deepEqual(r.line, { v: 1, refused: "bad_form" }, JSON.stringify([argv, answer]));
    assert.deepEqual(h.svc.log, [], "nothing sent");
    assert.equal(existsSync(h.p.identity), false, "no identity directory");
    if (argv[0] === "--fleet") assert.equal(locks, 0, "no lock taken");
  }
  const h = setup();
  const r = await h.run(undefined, { lock: async () => ({ release() {}, held: () => false }) });
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(existsSync(h.p.identity), false, "no identity directory without the lock");
});

// ---- d3r7: the intent durable (with its directory entries) before any request; directories made whole; the chain read
// through a rate limit; a head that goes back; a code's expiry checked; a prompted anchor asked before the lock

/** io and fsx that log each fsync by its path, each directory's creation and each link, into `ev`. */
function syncLog(ev, { failFsync = () => false } = {}) {
  const paths = new Map();
  const io = {
    ...realIo,
    open: (q, f, m) => { const fd = realIo.open(q, f, m); paths.set(fd, String(q)); return fd; },
    fsync: (fd) => { const q = paths.get(fd); if (q !== undefined && failFsync(q)) throw Object.assign(new Error("fsync"), { code: "EIO" }); realIo.fsync(fd); if (q !== undefined) ev.push(`fsync ${q}`); },
    rename: (a, b) => { realIo.rename(a, b); ev.push(`made ${b}`); },
  };
  const fsx = {
    ...fs,
    openSync: (q, ...r) => { const fd = fs.openSync(q, ...r); paths.set(fd, String(q)); return fd; },
    mkdirSync: (q, ...r) => { const had = existsSync(q); const out = fs.mkdirSync(q, ...r); if (!had) ev.push(`made ${q}`); return out; },
    linkSync: (a, b) => { fs.linkSync(a, b); ev.push(`made ${b}`); },
  };
  return { io, fsx };
}
/** Before the first POST in `ev`: was `dir` fsynced after the last entry made in it? */
const durableBefore = (ev, dir) => {
  const post = ev.indexOf("POST");
  assert.ok(post >= 0, "a POST was sent");
  const made = ev.slice(0, post).map((e, i) => (e.startsWith("made ") && e.slice(5).startsWith(`${dir}/`) && !e.slice(5 + dir.length + 1).includes("/") ? i : -1)).filter((i) => i >= 0);
  const synced = ev.slice(0, post).map((e, i) => (e === `fsync ${dir}` ? i : -1)).filter((i) => i >= 0);
  return synced.length > 0 && (made.length === 0 || synced.at(-1) > made.at(-1));
};

test("d3r7: the first POST only once the intent and every directory entry reaching it are durable: the identity directory and, for a new one, its parent; a retry after the intent's directory fsync failed syncs again before any request", async () => {
  // a new identity directory
  const h = setup();
  const ev = [];
  const pair = h.svc.pair;
  h.svc.pair = async (...a) => { ev.push("POST"); return pair(...a); };
  const { root } = h;
  const parent = join(root, "var/lib/sagebrush");
  assert.equal((await h.run(undefined, { ...syncLog(ev), onSleep: approveSoon(h) })).code, 0);
  assert.ok(durableBefore(ev, h.p.identity), "the intent's directory fsynced after the intent, before the POST");
  assert.ok(durableBefore(ev, parent), "the parent fsynced after the identity directory's entry, before the POST");
});

test("d3r7: the intent published, then its directory's fsync failed: nothing sent; the retry fsyncs the directory and its parent before any request", async () => {
  const g = setup();
  const ev2 = [];
  const pair2 = g.svc.pair;
  g.svc.pair = async (...a) => { ev2.push("POST"); return pair2(...a); };
  let once = true;
  const failing = syncLog([], { failFsync: (q) => { if (q === g.p.identity && once && existsSync(join(g.p.identity, PAIRING))) { once = false; return true; } return false; } });
  const r = await g.run(undefined, failing);
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(ev2.length, 0, "nothing sent");
  assert.ok(g.intent(), "the intent published");
  assert.equal((await g.run([], { ...syncLog(ev2), onSleep: approveSoon(g) })).code, 0);
  assert.ok(durableBefore(ev2, g.p.identity), "the retry fsynced the intent's directory before its POST");
  assert.ok(durableBefore(ev2, join(g.root, "var/lib/sagebrush")), "and its parent");
});

test("d3r7: under umask 0200, a crash right after any directory's mkdir (before its mode is set): the next run, under the usual umask, pairs", async () => {
  let done = false;
  for (let k = 1; !done; k++) {
    const h = setup();
    let n = 0;
    const fsx = { ...fs, mkdirSync: (...a) => { const out = fs.mkdirSync(...a); if (++n === k) throw Object.assign(new Error("crash"), { code: "crash" }); return out; } };
    const old = process.umask(0o200);
    let r;
    try { r = await h.run(undefined, { fsx, onSleep: approveSoon(h) }); } finally { process.umask(old); }
    if (r.code === 0) { done = true; assert.ok(k > 2, "the identity and chain directories were both made"); break; }
    assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" }, `k=${k}`);
    const again = await h.run(undefined, { onSleep: approveSoon(h) });
    assert.deepEqual(again.line, { v: 1, paired: true }, `k=${k}`);
    assert.equal(await h.state(), "PAIRED", `k=${k}`);
    for (const d of [h.p.identity, join(h.p.identity, "chain")]) assert.equal(fs.statSync(d).mode & 0o777, 0o700, `k=${k}: ${d}`);
  }
});

test("d3r7: the chain read through the service's rate limit: a 429 rate waits its retry_after_s and reads the same page again, and pairs; a transport failure is retried too; a wait past the read's deadline, or a signal in it, refuses with nothing written", async () => {
  const h = setup({ pageSize: 1, chainRate: { limit: 2, windowMs: 60_000 } });
  let timeouts = 1;
  const page = h.svc.chainPage;
  h.svc.chainPage = async (...a) => (h.svc.log.filter((x) => x === "chain").length === 4 && timeouts-- > 0 ? (h.svc.log.push("chain"), { cls: "timeout" }) : page(...a));
  const r = await h.run(undefined, { onSleep: approveSoon(h) });
  assert.deepEqual(r.line, { v: 1, paired: true });
  assert.ok(h.svc.log.filter((x) => x === "rate").length >= 2, "rate-limited more than once");
  assert.equal(await h.state(), "PAIRED");
  // a retry_after past the deadline
  const g = setup({ pageSize: 1, chainRate: { limit: 2, windowMs: 60_000, retryAfterS: (PAIR.CHAIN_DEADLINE_MS ?? 30 * 60_000) / 1000 } });
  assert.deepEqual((await g.run(undefined, { onSleep: approveSoon(g) })).line, { v: 1, refused: "outcome_unknown" });
  assert.equal(g.writes.length, 0);
  // a signal while waiting
  const s = setup({ pageSize: 1, chainRate: { limit: 2, windowMs: 60_000 } });
  const ac = new AbortController();
  const r3 = await s.run(undefined, { signal: ac.signal, onSleep: async () => { await approveSoon(s)(); if (s.svc.log.includes("rate")) ac.abort(); } });
  assert.deepEqual(r3.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(s.writes.length, 0);
  assert.ok(s.intent(), "the attempt kept");
  // the real transport surfaces the refusal's status and body (retry_after_s)
  const svc = realService({ fetch: async () => new Response(JSON.stringify({ error: "rate", retry_after_s: 60 }), { status: 429 }) });
  assert.deepEqual(await svc.chainPage("https://x.invalid", "/api/fleet/v1/host/chain", "sig"), { status: 429, json: { error: "rate", retry_after_s: 60 } });
});

test("d3r7: a paged chain read whose advertised head goes back (6, then 5, 5) is refused: no pin, no certificate", async () => {
  const h = setup({ pageSize: 2 });
  const heads = [6, 5, 5];
  const page = h.svc.chainPage;
  h.svc.chainPage = async (...a) => {
    const r = await page(...a);
    const v = JSON.parse(Buffer.from(r.bytes).toString("utf8"));
    return { bytes: canonBytes({ ...v, head: heads.shift() ?? v.head }) };
  };
  const r = await h.run(undefined, { onSleep: approveSoon(h) });
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(h.writes.length, 0, "the writer never reached");
  assert.equal(existsSync(join(h.p.identity, "pin")), false);
  assert.equal(existsSync(join(h.p.identity, "host-cert")), false);
  assert.ok(h.intent(), "the attempt kept");
});

test("d3r7: a create reply whose code expiry isn't a sane time (-1, 0, a fraction, years away, days past) is malformed: outcome_unknown, nothing saved; the valid retry completes", async () => {
  for (const e of [-1, 0, 1.5, T0 + 10 * 365 * 86_400_000, T0 - 2 * 86_400_000, Number.MAX_SAFE_INTEGER + 2]) {
    const h = setup();
    const pair = h.svc.pair;
    let n = 0;
    // (no interruption: the reply's own validation must refuse it; a weakened check would save the stray id and poll it)
    h.svc.pair = async (...a) => { const r = await pair(...a); if (++n > 1) return r; return { status: 200, json: { pairing: newId(), code: "abcdefgh", expires_at_ms: e } }; };
    const r = await h.run(undefined);
    assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" }, String(e));
    assert.equal(Object.hasOwn(h.intent(), "pairing"), false, `${e}: no pairing id saved`);
    await h.svc.approve(h.intent().host);
    h.svc.log.length = 0;
    assert.deepEqual((await h.run([])).line, { v: 1, paired: true }, String(e));
    assert.deepEqual(h.svc.log.slice(0, 2), ["pair", "result"], `${e}: re-POSTed, then polled`);
  }
});

test("d3r7: with the production lock, a fresh host without a lock file, no --fleet and no fingerprint typed: bad_form, nothing sent, nothing written (no lock file either); a fingerprint typed pairs under that lock", async () => {
  const tree = (d) => fs.readdirSync(d, { recursive: true }).sort();
  for (const answer of [null, "not-a-fingerprint"]) {
    const h = setup({ answer });
    assert.equal(existsSync(h.p.lock), false, "(no lock file yet)");
    const before = tree(h.root);
    const r = await h.run(["--service", AUD], { lock: undefined });
    assert.deepEqual(r.line, { v: 1, refused: "bad_form" }, String(answer));
    assert.deepEqual(h.svc.log, []);
    assert.deepEqual(tree(h.root), before, "no file made");
  }
  const h = setup({ answer: FP });
  const r = await h.run(["--service", AUD], { lock: undefined, onSleep: approveSoon(h) });
  assert.deepEqual(r.line, { v: 1, paired: true });
  assert.ok(existsSync(h.p.lock), "(the production lock was taken)");
});

// ---- d3r8: a PAIRED reconcile only for the attempt named; every request through one gate (the lock, the signal);
// the chain's deadline after each page; the reset removes the intent; only registered reasons out

test("d3r8: the identity committed, the intent left: a rerun with a different --fleet (or service) is not_granted, the intent kept, nothing sent; an intent whose anchor isn't the pinned fleet's is not_granted too; the right one reports paired", async () => {
  const h = setup();
  const real = (await import("../lib/fleet/host/identity.mjs")).pairWrite;
  await h.run(undefined, { onSleep: approveSoon(h), pairWrite: async (...a) => { await real(...a); throw new Error("crash"); } });
  assert.equal(await h.state(), "PAIRED");
  const bytes = h.intentBytes();
  const x = h.intent();
  h.svc.log.length = 0;
  for (const argv of [["--fleet", "aaaa-aaaa-aaaa-aaaa-aaaa"], ["--fleet", FP, "--service", "https://sagebrush.space"]]) {
    assert.deepEqual((await h.run(argv)).line, { v: 1, refused: "not_granted" }, JSON.stringify(argv));
    assert.deepEqual(h.intentBytes(), bytes, "the intent kept");
  }
  // an intent naming the certificate's host but another anchor than the pinned fleet's genesis
  writeFileSync(join(h.p.identity, PAIRING), JSON.stringify({ ...x, fleet_fp: "a".repeat(20) }) + "\n", { mode: 0o600 });
  assert.deepEqual((await h.run([])).line, { v: 1, refused: "not_granted" });
  assert.ok(h.intentBytes(), "kept");
  writeFileSync(join(h.p.identity, PAIRING), bytes, { mode: 0o600 });
  assert.deepEqual(h.svc.log, [], "nothing sent");
  assert.deepEqual((await h.run(["--fleet", FP])).line, { v: 1, paired: true });
  assert.equal(h.intentBytes(), null);
});

test("d3r8: no request by a run that lost the lock: lost in the directory sync before the first POST, in a poll's wait, or during a chain page: outcome_unknown, the intent kept, no request after the loss", async () => {
  // in the parent's sync, right before the first POST
  const h = setup();
  let held = true;
  const lock = async () => ({ release() {}, held: () => held });
  const parent = join(h.root, "var/lib/sagebrush");
  const fsx = { ...fs, openSync: (q, ...r) => { if (String(q) === parent && existsSync(join(h.p.identity, PAIRING))) held = false; return fs.openSync(q, ...r); } };
  assert.deepEqual((await h.run(undefined, { lock, fsx })).line, { v: 1, refused: "outcome_unknown" });
  assert.deepEqual(h.svc.log, [], "no POST");
  assert.ok(h.intent(), "the intent kept");
  // in a poll's wait: no further poll
  const g = setup();
  let held2 = true;
  const r2 = await g.run(undefined, { lock: async () => ({ release() {}, held: () => held2 }), onSleep: () => { held2 = false; } });
  assert.deepEqual(r2.line, { v: 1, refused: "outcome_unknown" });
  assert.deepEqual(g.svc.log, ["pair", "result"], "no poll after the loss");
  // during a chain page: its reply not used, no further page
  const c = setup({ pageSize: 1 });
  let held3 = true;
  const page = c.svc.chainPage;
  c.svc.chainPage = async (...a) => { const r = await page(...a); held3 = false; return r; };
  const r3 = await c.run(undefined, { lock: async () => ({ release() {}, held: () => held3 }), onSleep: approveSoon(c) });
  assert.deepEqual(r3.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(c.svc.log.filter((x) => x === "chain").length, 1, "one page, no more");
  assert.equal(c.writes.length, 0);
});

test("d3r8: the chain's deadline after each page: a valid final page arriving 1,800,001 ms after the read began (after rate waits) is never committed; at exactly the deadline it is", async () => {
  const deadline = PAIR.CHAIN_DEADLINE_MS ?? 30 * 60_000;
  for (const [dt, want] of [[deadline + 1, { v: 1, refused: "outcome_unknown" }], [deadline, { v: 1, paired: true }]]) {
    const h = setup({ pageSize: 1, chainRate: { limit: 2, windowMs: 60_000 } });
    const page = h.svc.chainPage;
    let first = null;
    h.svc.chainPage = async (o, target, hd) => {
      if (first === null) first = h.clock.now();
      const r = await page(o, target, hd);
      if (r.bytes && target.endsWith(`after=${ENTRIES.length - 2}`)) h.clock.t = first + dt; // (the final page, slow to arrive)
      return r;
    };
    const r = await h.run(undefined, { onSleep: approveSoon(h) });
    assert.deepEqual(r.line, want, `dt=${dt}`);
    assert.ok(h.svc.log.includes("rate"), "after rate waits");
    if (want.refused) {
      assert.equal(h.writes.length, 0);
      assert.equal(existsSync(join(h.p.identity, "pin")), false);
      assert.equal(existsSync(join(h.p.identity, "host-cert")), false);
    }
  }
});

test("d3r8: reset-identity removes a malformed intent (durably, under its lock); a pair before it refuses bad_form and says to run reset-identity; after it and a first boot, a new attempt pairs", async () => {
  const h = setup();
  mkdirSync(h.p.identity, { recursive: true, mode: 0o700 });
  fs.chmodSync(h.p.identity, 0o700);
  writeFileSync(join(h.p.identity, PAIRING), "{\"v\":1,", { mode: 0o600 });
  const r = await h.run();
  assert.deepEqual(r.line, { v: 1, refused: "bad_form" });
  assert.deepEqual(h.svc.log, []);
  const said = h.out.join("");
  const sys = { stopAll: async () => ({ proven: true }), stopBroker: async () => ({ proven: true }) }; // (no real stop)
  assert.deepEqual(await resetIdentity(h.p, sys, { rootUid: UID }), { state: "NO_KEYS" });
  assert.equal(h.intentBytes(), null, "the intent removed by the reset");
  firstBoot(h.p, { machineId: machine, brokerUid: UID });
  const again = await h.run(undefined, { onSleep: approveSoon(h) });
  assert.deepEqual(again.line, { v: 1, paired: true });
  assert.match(said, /reset-identity/, "the way out, in words");
});

test("d3r8: only registered reasons reach the line: a create or a poll refused with an unregistered reason is outcome_unknown; a registered one passes as itself", async () => {
  const h = setup();
  h.svc.pair = async () => ({ status: 400, json: { error: "unregistered_reason" } });
  assert.deepEqual((await h.run()).line, { v: 1, refused: "outcome_unknown" });
  const g = setup();
  g.svc.result = async () => ({ status: 400, json: { error: "unregistered_reason" } });
  assert.deepEqual((await g.run()).line, { v: 1, refused: "outcome_unknown" });
  const k = setup();
  k.svc.pair = async () => ({ status: 409, json: { error: "stale_generation" } });
  assert.deepEqual((await k.run()).line, { v: 1, refused: "stale_generation" });
});

test("d3r8: the poll is bounded by the attempt's resume horizon, whatever the service answers: a service pending forever ends the run (outcome_unknown, no request past the horizon); the rerun reports pairing_expired", async () => {
  const h = setup();
  const ac = new AbortController(); // (a backstop: an unbounded poll fails the row instead of hanging it)
  h.svc.result = async () => { h.svc.log.push("result"); if (h.svc.log.length > 20) ac.abort(); return { status: 200, json: { state: "pending" } }; };
  const r = await h.run(undefined, { signal: ac.signal, onSleep: () => { h.clock.t += 24 * 60 * 60 * 1000; } });
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.ok(h.svc.log.filter((x) => x === "result").length <= 8, "no poll past the horizon");
  assert.ok(h.intent(), "the attempt kept");
  assert.deepEqual((await h.run([])).line, { v: 1, refused: "pairing_expired" });
});

// ---- d3r9: the Codex hold at 1c39f27 (findings 2, 3 and 5; 1 and 4 are backlog, see the PR's classification table)

test("d3r9: a poll answered 503 with a not_found body is a fault, not the registered 404: outcome_unknown, the attempt kept; the rerun polls the same pairing and pairs", async () => {
  const h = setup();
  const result = h.svc.result;
  let once = true;
  h.svc.result = async (...a) => { if (once) { once = false; return { status: 503, json: { error: "not_found" } }; } return result(...a); };
  assert.deepEqual((await h.run()).line, { v: 1, refused: "outcome_unknown" });
  const kept = h.intent();
  assert.ok(kept?.pairing, "the attempt and its pairing kept");
  const r = await h.run(undefined, { onSleep: approveSoon(h) });
  assert.deepEqual(r.line, { v: 1, paired: true });
  assert.equal(h.svc.byHost.size, 1, "one attempt at the service, not two (the rerun resumed the same pairing)");
});

test("d3r9: a lock file a crash left 0400 (between its create and its fchmod, under a narrow umask) is finished by the next run, which pairs; a wider or foreign one still refuses", async () => {
  const h = setup();
  fs.writeFileSync(h.p.lock, "", { mode: 0o400 });
  fs.chmodSync(h.p.lock, 0o400);
  const r = await h.run(undefined, { lock: undefined, onSleep: approveSoon(h) });
  assert.deepEqual(r.line, { v: 1, paired: true });
  assert.equal(fs.statSync(h.p.lock).mode & 0o777, 0o600);
  const g = setup();
  fs.writeFileSync(g.p.lock, "", { mode: 0o644 });
  fs.chmodSync(g.p.lock, 0o644);
  assert.deepEqual((await g.run(undefined, { lock: undefined })).line, { v: 1, refused: "bad_form" });
});

test("d3r9: a chain retry that wakes past the read's deadline sends nothing more: outcome_unknown, one chain request, no identity written", async () => {
  const h = setup();
  let pages = 0, chain = false;
  h.svc.chainPage = async () => { chain = true; pages += 1; return { status: 429, json: { error: "rate", retry_after_s: 1799 } }; };
  const r = await h.run(undefined, { onSleep: async () => { if (chain) h.clock.t += 1001; else await approveSoon(h)(); } });
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(pages, 1, "no request after the deadline");
  assert.equal(await h.state(), "FRESH");
});

// ---- d3r10: the Codex hold at 1704188 (findings 1, 2 and 5 fixed, 6 a test fix; 3 and 4 are backlog, #3420)

test("d3r10: an empty directory where the intent belongs doesn't strand reset-identity: NO_KEYS, the marker cleared, and a new attempt pairs after first boot", async () => {
  const h = setup();
  mkdirSync(h.p.identity, { recursive: true, mode: 0o700 });
  fs.chmodSync(h.p.identity, 0o700);
  mkdirSync(join(h.p.identity, PAIRING));
  const sys = { stopAll: async () => ({ proven: true }), stopBroker: async () => ({ proven: true }) }; // (no real stop)
  assert.deepEqual(await resetIdentity(h.p, sys, { rootUid: UID }), { state: "NO_KEYS" });
  assert.equal(existsSync(join(h.p.identity, PAIRING)), false);
  firstBoot(h.p, { machineId: machine, brokerUid: UID });
  assert.deepEqual((await h.run(undefined, { onSleep: approveSoon(h) })).line, { v: 1, paired: true });
});

test("d3r10: a poll answered 503, with a rate body or a plain one, is a fault, not the registered 429: outcome_unknown after one poll, the attempt kept", async () => {
  for (const json of [{ error: "rate" }, null]) {
    const h = setup();
    const result = h.svc.result;
    let polls = 0;
    h.svc.result = async (...a) => { polls += 1; if (polls === 1) return { status: 503, json }; return result(...a); };
    const r = await h.run(undefined, { onSleep: approveSoon(h) });
    assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" }, JSON.stringify(json));
    assert.equal(polls, 1);
    assert.ok(h.intent(), "the attempt kept");
  }
});

test("d3r10: the wait between polls leaves no abort listener behind (the command's default sleep)", async () => {
  const { abortableSleep } = await import("../lib/fleet/host/pair.mjs");
  const { getEventListeners } = await import("node:events");
  const ac = new AbortController();
  const sleep = abortableSleep(ac.signal);
  for (let i = 0; i < 11; i++) await sleep(1);
  assert.equal(getEventListeners(ac.signal, "abort").length, 0);
  const waiting = sleep(60_000);
  assert.equal(getEventListeners(ac.signal, "abort").length, 1, "(one while waiting)");
  ac.abort();
  await waiting; // (the abort ends the wait at once)
});

// ---- d3r11: the Codex hold at 62a9676

test("d3r11: the production transport gives a non-200 answer as its status whatever its body (an empty or plain-text 503 is a fault, so the poll stops: no retry); only a 200 that isn't JSON is a bad reply", async () => {
  const { boundedPost } = await import("../lib/fleet/host/pair.mjs");
  const answer = (status, text) => async () => new Response(text, { status });
  assert.deepEqual(await boundedPost(answer(503, "Service Unavailable"), "https://x.invalid/a", "{}", {}), { status: 503, json: null });
  assert.deepEqual(await boundedPost(answer(503, ""), "https://x.invalid/a", "{}", {}), { status: 503, json: null });
  assert.deepEqual(await boundedPost(answer(429, '{"error":"rate"}'), "https://x.invalid/a", "{}", {}), { status: 429, json: { error: "rate" } });
  assert.deepEqual(await boundedPost(answer(200, "not json"), "https://x.invalid/a", "{}", {}), { cls: "bad_reply" });
  // (and the poll, given that answer, stops after one poll with the attempt kept)
  const h = setup();
  const result = h.svc.result;
  let polls = 0;
  h.svc.result = async (...a) => { polls += 1; return polls === 1 ? { status: 503, json: null } : result(...a); };
  assert.deepEqual((await h.run(undefined, { onSleep: approveSoon(h) })).line, { v: 1, refused: "outcome_unknown" });
  assert.equal(polls, 1);
  assert.ok(h.intent());
});

test("d3r11: reset-identity removes a durable write's leftover temporary of the intent (.pairing.json.<pid>.tmp), which first boot doesn't bring back", async () => {
  const h = setup();
  mkdirSync(h.p.identity, { recursive: true, mode: 0o700 });
  fs.chmodSync(h.p.identity, 0o700);
  writeFileSync(join(h.p.identity, PAIRING), "{}", { mode: 0o600 });
  writeFileSync(join(h.p.identity, `.${PAIRING}.4242.tmp`), "{}", { mode: 0o600 });
  const sys = { stopAll: async () => ({ proven: true }), stopBroker: async () => ({ proven: true }) }; // (no real stop)
  assert.deepEqual(await resetIdentity(h.p, sys, { rootUid: UID }), { state: "NO_KEYS" });
  firstBoot(h.p, { machineId: machine, brokerUid: UID });
  assert.deepEqual(fs.readdirSync(h.p.identity).filter((n) => n.includes(PAIRING)), []);
});

// ---- d3r12: the Codex hold at ac21db9

test("d3r12: a 503 is its status even with no body, or a body that errors mid-stream: the poll stops after one", async () => {
  const { boundedPost } = await import("../lib/fleet/host/pair.mjs");
  const broken = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("{")); c.error(new Error("reset")); } });
  assert.deepEqual(await boundedPost(async () => new Response(null, { status: 503 }), "https://x.invalid/a", "{}", {}), { status: 503, json: null });
  assert.deepEqual(await boundedPost(async () => new Response(broken, { status: 503 }), "https://x.invalid/a", "{}", {}), { status: 503, json: null });
});

test("d3r12: a non-empty directory where the intent belongs doesn't strand reset-identity either", async () => {
  const h = setup();
  mkdirSync(join(h.p.identity, PAIRING), { recursive: true });
  writeFileSync(join(h.p.identity, PAIRING, "x"), "");
  fs.chmodSync(h.p.identity, 0o700);
  const sys = { stopAll: async () => ({ proven: true }), stopBroker: async () => ({ proven: true }) }; // (no real stop)
  assert.deepEqual(await resetIdentity(h.p, sys, { rootUid: UID }), { state: "NO_KEYS" });
  assert.equal(existsSync(join(h.p.identity, PAIRING)), false);
});

// ---- d3r13: the Codex hold at 959575a

test("d3r13: a 503 whose body stalls past the deadline is that 503, not a timeout (the poll stops after one)", async () => {
  const { boundedPost } = await import("../lib/fleet/host/pair.mjs");
  const stalled = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("{")); } }); // (never closes)
  assert.deepEqual(await boundedPost(async () => new Response(stalled, { status: 503 }), "https://x.invalid/a", "{}", {}, { ms: 200 }), { status: 503, json: null });
  // (and a request with no answer at all is still a timeout)
  assert.deepEqual(await boundedPost(() => new Promise(() => {}), "https://x.invalid/a", "{}", {}, { ms: 100 }), { cls: "timeout" });
});

test("d3r13: a saved intent whose fleet fingerprint isn't a string (an array holding one) is malformed: bad_form, no request, the intent unchanged", async () => {
  const h = setup();
  const ac = new AbortController(); // (the first run stops before its request: only the intent is written)
  h.svc.pair = async () => { ac.abort(); return { status: 503, json: null }; };
  await h.run(undefined, { signal: ac.signal });
  const x = JSON.parse(h.intentBytes());
  x.fleet_fp = [x.fleet_fp];
  writeFileSync(join(h.p.identity, PAIRING), JSON.stringify(x), { mode: 0o600 });
  const before = h.intentBytes();
  h.svc.log.length = 0;
  assert.deepEqual((await h.run([])).line, { v: 1, refused: "bad_form" });
  assert.deepEqual(h.svc.log, []);
  assert.deepEqual(h.intentBytes(), before);
});

// ---- d3r14: the Codex hold at 99d8214

test("d3r14: an answer first seen at or past the request's deadline is a timeout, whatever its status (a late 404 never drops the attempt)", async () => {
  const { boundedPost } = await import("../lib/fleet/host/pair.mjs");
  const late = () => new Promise((r) => { const t0 = performance.now(); while (performance.now() - t0 < 60) { /* (block past the deadline, so the timer can't run first) */ } r(new Response('{"error":"not_found"}', { status: 404 })); });
  assert.deepEqual(await boundedPost(late, "https://x.invalid/a", "{}", {}, { ms: 50 }), { cls: "timeout" });
});

test("d3r14: a poll answered 200 with a body that isn't JSON, or is over its cap, is a fault: outcome_unknown after one poll, the attempt kept", async () => {
  for (const cls of ["bad_reply", "oversize"]) {
    const h = setup();
    const result = h.svc.result;
    let polls = 0;
    h.svc.result = async (...a) => { polls += 1; return polls === 1 ? { cls } : result(...a); };
    assert.deepEqual((await h.run(undefined, { onSleep: approveSoon(h) })).line, { v: 1, refused: "outcome_unknown" }, cls);
    assert.equal(polls, 1, cls);
    assert.ok(h.intent(), cls);
  }
});

// ---- d3r15: SEC B and TESTS at 0da7cac

test("d3r15: a 200 with no body is a bad reply, not a network failure (the poll stops: outcome_unknown, the attempt kept)", async () => {
  const { boundedPost } = await import("../lib/fleet/host/pair.mjs");
  assert.deepEqual(await boundedPost(async () => new Response(null, { status: 200 }), "https://x.invalid/a", "{}", {}), { cls: "bad_reply" });
});

test("d3r15: a 404 whose headers arrive in time but whose body completes past the deadline is the status alone (no reason): the poll keeps the attempt", async () => {
  const { boundedPost } = await import("../lib/fleet/host/pair.mjs");
  // (the body completes past the deadline before the deadline's timer can run: the clock must decide, not the timer's turn)
  const slow = new ReadableStream({ pull(c) { const t0 = performance.now(); while (performance.now() - t0 < 80) { /* (block) */ } c.enqueue(new TextEncoder().encode('{"error":"not_found"}')); c.close(); } }, { highWaterMark: 0 }); // (pulled only when read: after the headers)
  const r = await boundedPost(async () => new Response(slow, { status: 404 }), "https://x.invalid/a", "{}", {}, { ms: 50 });
  assert.deepEqual(r, { status: 404, json: null });
  const h = setup();
  const result = h.svc.result;
  let polls = 0;
  h.svc.result = async (...a) => { polls += 1; return polls === 1 ? r : result(...a); };
  assert.deepEqual((await h.run(undefined, { onSleep: approveSoon(h) })).line, { v: 1, refused: "outcome_unknown" });
  assert.equal(polls, 1);
  assert.ok(h.intent(), "the attempt kept");
});

test("d3r15: the poll's retry rule, pinned: a network failure polls again (and pairs); a redirect is a fault (outcome_unknown after one poll, the attempt kept)", async () => {
  for (const [cls, expect, polls] of [["network", { v: 1, paired: true }, 2], ["redirect", { v: 1, refused: "outcome_unknown" }, 1]]) {
    const h = setup();
    const result = h.svc.result;
    let n = 0;
    h.svc.result = async (...a) => { n += 1; return n === 1 ? { cls } : result(...a); };
    assert.deepEqual((await h.run(undefined, { onSleep: approveSoon(h) })).line, expect, cls);
    assert.equal(n, polls, cls);
  }
});

// ---- d3r16: Codex at acc1a6c

test("d3r16: a redirect through Node's real fetch is a redirect, not a network failure: the poll stops after one (outcome_unknown, the attempt kept)", async () => {
  const { boundedPost } = await import("../lib/fleet/host/pair.mjs");
  const { createServer } = await import("node:http");
  const srv = createServer((req, res) => { req.resume(); res.writeHead(302, { location: "http://127.0.0.1:1/elsewhere" }); res.end(); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  try {
    const url = `http://127.0.0.1:${srv.address().port}/a`;
    assert.deepEqual(await boundedPost(globalThis.fetch, url, "{}", {}), { cls: "redirect" });
    const h = setup();
    const result = h.svc.result;
    let polls = 0;
    h.svc.result = async (...a) => { polls += 1; return polls === 1 ? boundedPost(globalThis.fetch, url, "{}", {}) : result(...a); };
    assert.deepEqual((await h.run(undefined, { onSleep: approveSoon(h) })).line, { v: 1, refused: "outcome_unknown" });
    assert.equal(polls, 1);
    assert.ok(h.intent(), "the attempt kept");
  } finally { srv.close(); }
});

test("d3r16: a refusal passes as itself only under its registered status: a 400 pairing_expired (host-local) or a 400 not_found (registered 404) is outcome_unknown, the attempt kept", async () => {
  for (const error of ["pairing_expired", "not_found"]) {
    const h = setup();
    let polls = 0;
    h.svc.result = async () => { polls += 1; return { status: 400, json: { error } }; };
    assert.deepEqual((await h.run(undefined, { onSleep: approveSoon(h) })).line, { v: 1, refused: "outcome_unknown" }, error);
    assert.equal(polls, 1, error);
    assert.ok(h.intent(), `${error}: the attempt kept`);
  }
  const k = setup();
  k.svc.pair = async () => ({ status: 400, json: { error: "not_found" } });
  assert.deepEqual((await k.run()).line, { v: 1, refused: "outcome_unknown" }, "the create too");
});

// ---- d3r17: Codex at 6bd349d

test("d3r17: the poll waits out a rate refusal's retry_after_s (as the chain read does), at least POLL_MS and at most POLL_WAIT_MAX_MS", async () => {
  const { POLL_WAIT_MAX_MS } = await import("../lib/fleet/host/pair.mjs");
  for (const [after, expect] of [[60, 60_000], [0, POLL_MS], [3600, POLL_WAIT_MAX_MS], [undefined, POLL_MS]]) {
    const h = setup();
    const result = h.svc.result;
    let n = 0;
    h.svc.result = async (...a) => { n += 1; return n === 1 ? { status: 429, json: after === undefined ? { error: "rate" } : { error: "rate", retry_after_s: after } } : result(...a); };
    const waits = [];
    const onSleep = approveSoon(h);
    const r = await h.run(undefined, { sleep: async (ms) => { waits.push(ms); h.clock.t += ms; await onSleep(); } });
    assert.deepEqual(r.line, { v: 1, paired: true }, String(after));
    assert.equal(waits[0], expect, `retry_after_s ${after}`);
  }
});

// ---- --no-tty: a machine runs the command (a pod's PID-1 agent), at every start

test("--no-tty: the code goes to stdout at once as one JSON line, the words to stderr, nothing is asked; paired as usual; --fleet is required", async () => {
  const h = setup({ pageSize: 2 });
  const stdout = [], stderr = [];
  let lineBeforeApproval = null, linesAtFirstPoll = null;
  const result = h.svc.result;
  h.svc.result = async (...a) => { linesAtFirstPoll ??= stdout.length; return result(...a); };
  const r = await h.run(["--fleet", FP, "--service", AUD, "--no-tty"], { stdout: (s) => stdout.push(s), stderr: (s) => stderr.push(s),
    onSleep: async () => { lineBeforeApproval ??= stdout.length; await approveSoon(h)(); } });
  assert.deepEqual(r, { code: 0, line: { v: 1, paired: true } });
  assert.equal(await h.state(), "PAIRED");
  assert.equal(lineBeforeApproval, 1, "the code line is out before the first sleep");
  assert.equal(linesAtFirstPoll, 1, "and before the first poll is sent");
  assert.equal(stdout.length, 1, "exactly one line");
  const rec = h.svc.only();
  assert.ok(stdout[0].endsWith("\n") && !stdout[0].slice(0, -1).includes("\n"), "one JSON line");
  const j = JSON.parse(stdout[0]);
  assert.deepEqual(Object.keys(j).sort(), ["pairing", "v"]);
  assert.equal(j.v, 1);
  assert.deepEqual(Object.keys(j.pairing).sort(), ["code", "expires_ms", "host_fingerprint"]);
  assert.equal(j.pairing.code, `${rec.code.slice(0, 4)}-${rec.code.slice(4)}`);
  assert.equal(j.pairing.expires_ms, rec.expires, "the service's own expiry");
  assert.match(j.pairing.host_fingerprint, /^[a-z2-7]{4}(-[a-z2-7]{4}){4}$/);
  assert.equal(j.pairing.host_fingerprint, showFingerprint(unb64(rec.fingerprint)), "the fingerprint the service was given, not just its form");
  assert.ok(stderr.join("").includes("Pairing code"), "the words on stderr");
  assert.deepEqual(h.out, [], "the injected terminal is never used");
  for (const argv of [["--no-tty"], ["--service", AUD, "--no-tty"], ["--fleet", FP, "--no-tty", "--no-tty"]]) assert.equal((await pairCommand(argv, {})).code, 2, JSON.stringify(argv));
});

test("--no-tty on a host already paired (its home restored on a new machine): paired at once, nothing sent; another fleet or service is not_granted; without --no-tty it stays in_progress", async () => {
  const h = setup();
  assert.equal((await h.run(undefined, { onSleep: approveSoon(h) })).code, 0);
  const sent = h.svc.log.length;
  const quiet = { stdout: () => {}, stderr: () => {} };
  assert.deepEqual((await h.run(["--fleet", FP, "--service", AUD, "--no-tty"], quiet)).line, { v: 1, paired: true });
  const defaultService = AUD === AUDIENCES[0];
  assert.deepEqual((await h.run(["--fleet", FP, "--no-tty"], quiet)).line, defaultService ? { v: 1, paired: true } : { v: 1, refused: "not_granted" },
    "no --service: the default service, compared with the pin's (SEC review at 5f5ad9f)");
  const other = FP.replace(/^(.)(.)/, (m, a, b) => `${a}${b === "a" ? "b" : "a"}`);
  assert.deepEqual((await h.run(["--fleet", other, "--service", AUD, "--no-tty"], quiet)).line, { v: 1, refused: "not_granted" }, "another fleet");
  assert.deepEqual((await h.run(undefined, {})).line, { v: 1, refused: "in_progress" }, "interactive: unchanged");
  assert.equal(h.svc.log.length, sent, "nothing sent by any of them");
});

test("--no-tty after a crash between the identity's commit and the intent's removal, against another service than the default: not_granted on every restart, the intent kept, nothing sent (Codex at 5d3d357)", async () => {
  if (AUD === AUDIENCES[0]) return; // (the fixtures' service must not be the default for this case)
  const h = setup();
  const real = (await import("../lib/fleet/host/identity.mjs")).pairWrite;
  const r = await h.run(undefined, { onSleep: approveSoon(h), pairWrite: async (...a) => { await real(...a); throw new Error("crash"); } });
  assert.deepEqual(r.line, { v: 1, refused: "outcome_unknown" });
  assert.equal(await h.state(), "PAIRED");
  assert.ok(h.intentBytes(), "the attempt's intent left behind");
  h.svc.log.length = 0;
  const quiet = { stdout: () => {}, stderr: () => {} };
  for (let i = 0; i < 2; i++) assert.deepEqual((await h.run(["--fleet", FP, "--no-tty"], quiet)).line, { v: 1, refused: "not_granted" }, `restart ${i + 1}`);
  assert.ok(h.intentBytes(), "kept");
  assert.deepEqual(h.svc.log, [], "nothing sent");
  assert.deepEqual((await h.run(["--fleet", FP, "--service", AUD, "--no-tty"], quiet)).line, { v: 1, paired: true }, "naming the attempt's service: paired, as before");
});

test("--no-tty with no --service and a PENDING attempt (not committed) of another service than the default: not_granted, the intent kept, nothing sent, never a poll (SEC review at 979e4d8, R1)", async () => {
  if (AUD === AUDIENCES[0]) return; // (the fixtures' service must not be the default for this case)
  const h = setup();
  const x = await leftAttempt(h); // (an attempt of AUD with its pairing id saved, the run killed as its code was shown)
  assert.equal(x.origin, AUD);
  const before = h.intentBytes();
  h.svc.log.length = 0;
  const r = await h.run(["--fleet", FP, "--no-tty"], { stdout: () => {}, stderr: () => {} });
  assert.deepEqual(r.line, { v: 1, refused: "not_granted" });
  assert.ok(h.intentBytes()?.equals(before), "the intent kept, unchanged");
  assert.deepEqual(h.svc.log, [], "nothing sent: no re-POST, no poll");
});

test("--no-tty on a paired host: the ownership lock lost after the reads reports outcome_unknown, never paired; nothing sent (Codex at 8a303d2)", async () => {
  const h = setup();
  assert.equal((await h.run(undefined, { onSleep: approveSoon(h) })).code, 0);
  h.svc.log.length = 0;
  let held = true;
  const real = (pp) => classify(pp, { machineId: machine, brokerUid: UID, rootUid: UID });
  const r = await h.run(["--fleet", FP, "--service", AUD, "--no-tty"], { stdout: () => {}, stderr: () => {},
    lock: async () => ({ release() {}, held: () => held }),
    classify: async (pp) => { const st = await real(pp); held = false; return st; } });
  assert.deepEqual(r, { code: 1, line: { v: 1, refused: "outcome_unknown" } });
  assert.deepEqual(h.svc.log, [], "nothing sent");
});
