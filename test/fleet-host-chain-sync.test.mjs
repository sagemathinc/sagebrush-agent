// Host supervisor (host daemon r2.5 §5, §6): the chain sync and its adoption. Fetching against the service's REAL chain
// read handler (core/chain-service.mjs handleChainRead) run in process behind a fake fetch, over the shared fixtures'
// honest chain and lease-key extension; the candidate; the coalesced sync; chain_fork; the adopter with real certificate
// checks (a removal of the certificate's signing device); and the executor's chain-adopt emergency against fake units.
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { b64, hostFingerprint, keyFromSeed, replayChain, seal, sha256b64 } from "../lib/fleet/index.mjs";
import { handleChainRead } from "../lib/fleet/core/chain-service.mjs";
import { parseSig } from "../lib/fleet/request.mjs";
import { classify, firstBoot, hostPaths } from "../lib/fleet/host/identity.mjs";
import { ChainSync, SYNC_EVERY_MS, boundedGet, buildCandidate, chainAdopter } from "../lib/fleet/host/chain-sync.mjs";
import { Supervisor } from "../lib/fleet/host/executor.mjs";
import { HostStore } from "../lib/fleet/host/host-store.mjs";
import { fenced } from "../lib/fleet/host/fence.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const F = JSON.parse(readFileSync(new URL("./fixtures/fleet-fixtures.json", import.meta.url), "utf8"));
const enc = (s) => new TextEncoder().encode(s);
const AUD = F.aud, FLEET = F.ids.fleet, HOST = F.ids.host, NOW = 1_800_000_000_000;
const N = keyFromSeed(Buffer.from(F.keys["device-native"].seed, "hex"));
const N2 = keyFromSeed(Buffer.from(F.keys["device-native-2"].seed, "hex"));
const HONEST = F.objects.chain.map(enc); // seq 0..5
const LEASED = F.leases.chain.map(enc); // the same 0..5, then 6..8 (lease keys and a policy)
// process.getuid doesn't exist off POSIX; there every test here is skipped (host-linux-only), so UID is never used.
const UID = process.getuid?.() ?? -1;
const tmp = () => tmpDir("sb-sync-");
/** A host root with the package's /var/lib/sagebrush (0755; the test's uid stands for root). */
const hostRoot = () => { const r = tmp(); mkdirSync(join(r, "var/lib/sagebrush"), { recursive: true, mode: 0o755 }); return r; };
const machine = () => "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
const ctx = { aud: AUD, fleet: FLEET };

/** The honest chain extended by one entry signed by `by`: { op, extra } (e.g. the second native device removing the first). */
async function extend(entries, by, byId, op, extra) {
  const st = await replayChain(entries, ctx);
  const body = { fleet: FLEET, aud: AUD, seq: st.seq + 1, prev: st.head, op, at_ms: NOW, auth_time_ms: NOW, ...extra };
  return [...entries, seal("sb.device-chain.v1", { kind: "device", id: byId, alg: "ed25519", key: by.key }, body, by)];
}

/** A paired host on disk at the honest chain's head (seq 5), its certificate signed by the native device N. */
async function pairedHost() {
  const root = hostRoot(), p = hostPaths(root);
  firstBoot(p, { machineId: machine, brokerUid: UID });
  const fresh = await classify(p, { machineId: machine, brokerUid: UID, rootUid: UID });
  const chain = await replayChain(HONEST, ctx);
  const pin = { fleet: FLEET, aud: AUD, seq: chain.seq, hash: chain.head };
  const body = { fleet: FLEET, aud: AUD, chain_seq: chain.seq, host: HOST, sign_key: b64(fresh.keys.sign.raw), enc_key: b64(fresh.keys.enc.raw),
    fingerprint: b64(await hostFingerprint(HOST, fresh.keys.sign.raw, fresh.keys.enc.raw)), name: "t", at_ms: NOW };
  const certBytes = seal("sb.host-cert.v1", { kind: "device", id: F.ids.device_native, alg: "ed25519", key: N.key }, body, N);
  mkdirSync(join(p.identity, "chain"), { recursive: true, mode: 0o700 });
  chmodSync(p.identity, 0o700);
  HONEST.forEach((e, s) => writeFileSync(join(p.identity, "chain", String(s)), e, { mode: 0o600 }));
  writeFileSync(join(p.identity, "pin"), JSON.stringify(pin), { mode: 0o600 });
  writeFileSync(join(p.identity, "host-cert"), certBytes, { mode: 0o600 });
  const paired = await classify(p, { machineId: machine, brokerUid: UID, rootUid: UID });
  assert.equal(paired.state, "PAIRED", paired.why);
  return { root, p, keys: paired.keys, pin, chain: paired.chain, certBytes };
}

/** The service: the REAL chain read handler over `serverChain`, its ctx in memory; records each request's gen. */
function service(h, serverChain, { head, per } = {}) {
  const calls = [];
  const sctx = {
    aud: AUD, now: NOW,
    host: async (id) => (id === HOST ? { fleet: FLEET, sign_key: h.keys.sign.raw, revoked: false } : null),
    currentGen: async () => 9,
    bucket: async () => true,
    nonces: { spend: async () => true },
    chain: { page: async (_f, after, max) => ({ head: head ?? serverChain.length - 1, entries: serverChain.slice(after + 1, after + 1 + (per ?? max)).map((bytes, i) => ({ seq: after + 1 + i, bytes: Buffer.from(bytes).toString() })) }) },
  };
  const fetch = async (url, init) => {
    const u = new URL(url);
    calls.push({ target: u.pathname + u.search, gen: Number(parseSig(init.headers["sagebrush-sig"]).gen) });
    const r = await handleChainRead({ method: init.method, target: u.pathname + u.search, scheme: "https", source: "t", header: init.headers["sagebrush-sig"], body: new Uint8Array(0) }, sctx);
    return new Response(r.body, { status: r.status, headers: r.headers });
  };
  return { fetch, calls };
}

/** A ChainSync for host `h`, its submit committing through the real adopter (no executor), unless `submit` is given. */
function syncFor(h, fetch, { gen = () => 3, submit } = {}) {
  let sync;
  const adopter = () => chainAdopter({ paths: h.p, certBytes: h.certBytes, keys: h.keys, pin: h.pin, sync, rootUid: UID, grantValidAt: async () => true });
  const commits = [];
  sync = new ChainSync({ snapshot: h.chain, aud: AUD, fleet: FLEET, host: HOST, signer: h.keys.sign, gen, origin: "https://dev.sagebrush.space", fetch, wall: () => NOW,
    submit: submit ?? (async (op) => { commits.push(op.candidate); adopter().commit(op.candidate); return { status: "adopted" }; }) });
  return { sync, commits };
}

test("buildCandidate: the entries from the snapshot, in order; the first bad one stops the page and keeps the verified prefix", async () => {
  const honest = await replayChain(HONEST, ctx);
  const all = await buildCandidate(honest, LEASED.slice(6), ctx);
  assert.equal(all.state.seq, 8);
  assert.equal(all.entries.length, 3);
  const bad = [LEASED[6], Buffer.concat([LEASED[7], Buffer.from(" ")]), LEASED[8]];
  const prefix = await buildCandidate(honest, bad, ctx);
  assert.equal(prefix.state.seq, 6);
  assert.equal(prefix.entries.length, 1);
  assert.equal(honest.seq, 5, "the snapshot itself never changes");
});

test("a sync against the REAL chain read: a signed request from the pin, the candidate adopted, the entries then the pin on disk, then the snapshot", async () => {
  const h = await pairedHost();
  const svc = service(h, LEASED);
  const { sync, commits } = syncFor(h, svc.fetch);
  const r = await sync.sync();
  assert.equal(r.status, "current", JSON.stringify(sync.counts));
  assert.deepEqual(svc.calls.map((c) => c.target), ["/api/fleet/v1/host/chain?after=5"]);
  assert.equal(commits.length, 1);
  assert.equal(commits[0].fromSeq, 6);
  assert.equal(sync.snapshot().seq, 8);
  const again = await classify(h.p, { machineId: machine, brokerUid: UID, rootUid: UID });
  assert.equal(again.state, "PAIRED");
  assert.equal(again.chain.seq, 8, "the pin on disk moved");
  // Current: the next sync asks from 8 and adopts nothing.
  assert.equal((await sync.sync()).status, "current");
  assert.equal(commits.length, 1);
});

test("the request's gen: the durable highwater, or 1 when no grant was ever accepted (never from the certificate)", async () => {
  for (const [hw, want] of [[0, 1], [4, 4]]) {
    const h = await pairedHost();
    const svc = service(h, LEASED);
    const { sync } = syncFor(h, svc.fetch, { gen: () => hw });
    assert.equal((await sync.sync()).status, "current", String(hw));
    assert.equal(svc.calls[0].gen, want, String(hw));
  }
});

test("chain_fork: a page with no entries and a head below the pin is never adopted; a mid-page bad entry adopts only the prefix and stops", async () => {
  const h = await pairedHost();
  const fork = service(h, HONEST.slice(0, 4), { head: 3 });
  const a = syncFor(h, fork.fetch);
  assert.equal((await a.sync.sync()).status, "chain_fork");
  assert.equal(a.sync.counts.chain_fork, 1);
  assert.equal(a.commits.length, 0);
  assert.equal(a.sync.snapshot().seq, 5);
  const g = await pairedHost();
  const spoiled = [...LEASED.slice(0, 7), Buffer.concat([LEASED[7], Buffer.from(" ")]), LEASED[8]];
  const b = syncFor(g, service(g, spoiled).fetch);
  assert.equal((await b.sync.sync()).status, "prefix");
  assert.deepEqual([b.sync.counts.bad_entry, b.sync.counts.unsupported_op], [1, 0]);
  assert.equal(b.sync.snapshot().seq, 6);
  assert.equal(b.commits[0].entries.length, 1);
});

test("an entry a newer version wrote: the prefix before it is adopted, it is never skipped, and it counts as unsupported_op, not bad_entry", async () => {
  const h = await pairedHost();
  const leased = await replayChain(LEASED.slice(0, 7), ctx);
  const N = keyFromSeed(new Uint8Array(Buffer.from(F.keys["device-native"].seed, "hex")));
  const newer = Buffer.from(seal("sb.device-chain.v1", { kind: "device", id: F.ids.device_native, alg: "ed25519", key: N.key },
    { fleet: FLEET, aud: AUD, seq: 7, prev: leased.head, op: "promote", at_ms: NOW, auth_time_ms: NOW }, N));
  const { sync, commits } = syncFor(h, service(h, [...LEASED.slice(0, 7), newer, LEASED[7]]).fetch);
  assert.equal((await sync.sync()).status, "prefix");
  assert.equal(sync.snapshot().seq, 6);
  assert.equal((await sync.sync()).status, "unsupported_op");
  assert.equal(sync.snapshot().seq, 6, "the pin stays before the entry");
  assert.equal(commits.length, 1);
  assert.deepEqual([sync.counts.unsupported_op, sync.counts.bad_entry, sync.counts.chain_fork], [2, 0, 0]);
});

test("an entry that doesn't follow the snapshot is chain_fork, never a bad or a newer entry: nothing is adopted and the pin stays", async () => {
  const N = keyFromSeed(new Uint8Array(Buffer.from(F.keys["device-native"].seed, "hex")));
  const entry = (seq, prev, op, extra = {}) => Buffer.from(seal("sb.device-chain.v1", { kind: "device", id: F.ids.device_native, alg: "ed25519", key: N.key },
    { fleet: FLEET, aud: AUD, seq, prev, op, at_ms: NOW, auth_time_ms: NOW, ...extra }, N));
  // (a chain rewritten at the pin's place, and served on from there: the entry after it names another head)
  for (const [op, extra] of [["promote", {}], ["policy", { policy: { require_native_for_widening: true } }]]) {
    const h = await pairedHost();
    const { sync, commits } = syncFor(h, service(h, [...HONEST.slice(0, 6), entry(6, "A".repeat(43), op, extra)]).fetch);
    assert.equal(sync.snapshot().seq, 5);
    assert.equal((await sync.sync()).status, "chain_fork", op);
    assert.deepEqual([sync.counts.chain_fork, sync.counts.bad_entry, sync.counts.unsupported_op], [1, 0, 0]);
    assert.equal(sync.snapshot().seq, 5);
    assert.equal(commits.length, 0);
  }
});

test("one sync at a time: two calls share one fetch; a refused adoption changes nothing", async () => {
  const h = await pairedHost();
  const svc = service(h, LEASED);
  const { sync } = syncFor(h, svc.fetch);
  const [x, y] = [sync.sync(), sync.sync()];
  assert.equal(x, y);
  await x;
  assert.equal(svc.calls.length, 1);
  const g = await pairedHost();
  const n = syncFor(g, service(g, LEASED).fetch, { submit: async () => ({ status: "refused", reason: "revoked" }) });
  assert.equal((await n.sync.sync()).status, "not_adopted");
  assert.equal(n.sync.snapshot().seq, 5);
});

test("pages until current: a service serving one entry a page is followed to its head, each page adopted in turn", async () => {
  const h = await pairedHost();
  const svc = service(h, LEASED, { per: 1 });
  const { sync, commits } = syncFor(h, svc.fetch);
  assert.equal((await sync.sync()).status, "current");
  assert.deepEqual(svc.calls.map((c) => c.target), ["after=5", "after=6", "after=7"].map((q) => `/api/fleet/v1/host/chain?${q}`));
  assert.deepEqual(commits.map((c) => c.fromSeq), [6, 7, 8]);
  assert.equal(sync.snapshot().seq, 8);
});

test("the transport: a redirect, a non-200, an oversize body, a stalled fetch and a late arrival are each refused by class; nothing adopted", async () => {
  const ok = () => new Response(new Uint8Array(10), { status: 200 });
  const cases = [
    ["redirect", async () => new Response(null, { status: 302, headers: { location: "https://elsewhere/" } }), {}],
    ["redirect", async () => { throw new TypeError("fetch failed", { cause: new Error("unexpected redirect") }); }, {}],
    ["status", async () => new Response("no", { status: 503 }), {}],
    ["oversize", async () => new Response(new ReadableStream({ pull(c) { c.enqueue(new Uint8Array(65536)); } }, { highWaterMark: 0 }), { status: 200 }), { max: 100000 }],
    ["timeout", () => new Promise(() => {}), { ms: 50 }],
    ["network", async () => { throw new TypeError("fetch failed"); }, {}],
  ];
  for (const [cls, f, o] of cases) assert.deepEqual(await boundedGet(f, "https://x/", {}, { max: 1000, ms: 2000, ...o }), { cls }, cls);
  // A late arrival on the monotonic clock: past the deadline when the response comes, whatever the timer did.
  let t = 0;
  assert.deepEqual(await boundedGet(async () => { t = 5000; return ok(); }, "https://x/", {}, { max: 1000, ms: 2000, mono: () => t }), { cls: "timeout" });
  assert.equal((await boundedGet(async () => ok(), "https://x/", {}, { max: 1000, ms: 2000 })).bytes.length, 10);
  // Through the sync: counted by class, the snapshot unchanged.
  const h = await pairedHost();
  const { sync, commits } = syncFor(h, async () => new Response("no", { status: 500 }));
  assert.equal((await sync.sync()).status, "failed");
  assert.equal(sync.counts.status, 1);
  assert.equal(commits.length, 0);
  assert.equal(sync.snapshot().seq, 5);
});

test("the sync's form: an https origin only; the snapshot only moves forward; the hourly schedule", async () => {
  const h = await pairedHost();
  const base = { snapshot: h.chain, aud: AUD, fleet: FLEET, host: HOST, signer: h.keys.sign, gen: () => 1, submit: async () => ({}) };
  for (const origin of ["http://dev.sagebrush.space", "https://u:p@dev.sagebrush.space", "https://dev.sagebrush.space/x", "https://dev.sagebrush.space/?q"]) {
    assert.throws(() => new ChainSync({ ...base, origin }), (e) => e.code === "bad_form", origin);
  }
  const set = [];
  const s = new ChainSync({ ...base, origin: "https://dev.sagebrush.space", fetch: async () => new Response("no", { status: 500 }),
    timers: { set: (ms, fn) => { set.push(ms); return { fn }; }, clear: () => {} } });
  assert.throws(() => s.swap(h.chain), (e) => e.code === "bad_form");
  assert.throws(() => s.swap({ ...h.chain, seq: 4 }), (e) => e.code === "bad_form");
  s.swap({ ...h.chain, seq: 6 });
  assert.equal(s.snapshot().seq, 6);
  // start: one sync now, then every SYNC_EVERY_MS.
  let fire;
  const t = new ChainSync({ ...base, origin: "https://dev.sagebrush.space", fetch: async () => new Response("no", { status: 500 }),
    timers: { set: (ms, fn) => { set.push(ms); fire = fn; return {}; }, clear: () => {} } });
  set.length = 0;
  t.start();
  assert.deepEqual(set, [0]);
  fire();
  await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(set, [0, SYNC_EVERY_MS]);
  assert.equal(t.counts.status, 1);
});

test("the adopter's writes: the revoked marker makes every later start REVOKED; entries that don't end at the pin are refused", async () => {
  const h = await pairedHost();
  const a = chainAdopter({ paths: h.p, certBytes: h.certBytes, keys: h.keys, pin: h.pin, sync: null, rootUid: UID, grantValidAt: async () => true });
  assert.throws(() => a.commit({ state: { seq: 7, head: "x" }, entries: [LEASED[6]], fromSeq: 6 }), (e) => e.code === "bad_form");
  assert.equal((await classify(h.p, { machineId: machine, brokerUid: UID, rootUid: UID })).chain.seq, 5, "nothing written");
  a.markRevoked();
  assert.equal((await classify(h.p, { machineId: machine, brokerUid: UID, rootUid: UID })).state, "REVOKED");
});

test("the adopter: a candidate that removes the certificate's signing device ends the certificate; the lease-key extension doesn't", async () => {
  const h = await pairedHost();
  const removed = await extend(HONEST, N2, F.ids.device_native_2, "remove", { remove: F.ids.device_native, regrants: [] });
  const candRemoved = await buildCandidate(h.chain, removed.slice(6), ctx);
  assert.equal(candRemoved.state.seq, 6);
  const a = chainAdopter({ paths: h.p, certBytes: h.certBytes, keys: h.keys, pin: h.pin, sync: null, rootUid: UID, grantValidAt: async () => true });
  assert.equal(await a.certValid(candRemoved.state), false);
  const candLeased = await buildCandidate(h.chain, LEASED.slice(6), ctx);
  assert.equal(await a.certValid(candLeased.state), true);
  // A grant check is the injected verifier's, with a FRESH clock at the call.
  const seen = [];
  let t = 100;
  const b = chainAdopter({ paths: h.p, certBytes: h.certBytes, keys: h.keys, pin: h.pin, sync: null, now: () => t++, grantValidAt: async (_s, _b, now) => { seen.push(now); throw new Error("expired"); } });
  assert.equal(await b.grantValid(candLeased.state, new Uint8Array(1)), false);
  assert.equal(await b.grantValid(candLeased.state, new Uint8Array(1)), false);
  assert.deepEqual(seen, [100, 101]);
});

// ---- the executor's chain-adopt (§6.2)

const entry = (agent) => ({ agent, tags: [], config: { x: 1 } });
const grantBytes = (gen, agents) => Buffer.from(JSON.stringify({ gen, agents: agents.map(entry) }));
const verify = (bytes) => { const body = JSON.parse(String(bytes)); return { body, digest: sha256b64(bytes), hash: sha256b64(Buffer.concat([Buffer.from("s"), bytes])) }; };
const bodyOf = (bytes) => JSON.parse(String(bytes));

/** The executor over fake units, with a fake chain seam recording its calls in `log`. */
async function exec({ certValid = true, grantValid = true, stuck = () => null, retryMs = 5 } = {}) {
  const fenceDir = join(tmp(), "fence"), log = [], units = {};
  let proofs = 0; // (the all-slice proofs so far: `stuck(n)` makes the n-th read "nonempty" or "throw")
  const u = (id) => (units[id] ??= { active: false, masked: false });
  const idOf = (unit) => /^sagebrush-agents?-([a-z2-7]{26})\.(service|slice)$/.exec(unit)?.[1] ?? null;
  const fx = {
    appendIntent: async () => {}, audit: () => {}, brokerGen: async () => {}, brokerRevoke: async () => {},
    stopUnit: async (id) => { log.push(["stop", id]); u(id).active = false; }, procCount: async (id) => (u(id).active ? 1 : 0),
    mask: async (id) => { u(id).masked = true; }, unmask: async (id) => { u(id).masked = false; },
    provision: async () => {}, writeUnit: async () => {}, daemonReload: async () => {}, systemdVersion: async () => "systemd 255 (255.4-1ubuntu8.19)\n",
    start: async (id) => { log.push(["start", id]); if (!u(id).masked && !fenced(id, { dir: fenceDir })) u(id).active = true; },
    isActive: async (id) => u(id).active, publishMap: async () => {}, sendAck: async () => {},
    sys: {
      stop: (unit) => { log.push(["sys-stop", unit]); for (const [id, s] of Object.entries(units)) if (unit === "sagebrush-agents.slice" || idOf(unit) === id) s.active = false; },
      jobs: () => [], cancel: () => {}, rootUnits: () => [],
      activeAgentUnits: () => Object.entries(units).filter(([, s]) => s.active).map(([id]) => `sagebrush-agent-${id}.service`),
      procCount: (unit) => {
        if (unit === "sagebrush-agents.slice") {
          const how = stuck(proofs++);
          if (how === "throw") throw new Error("cgroup.procs unreadable");
          if (how === "nonempty") return 1;
        }
        return Object.entries(units).filter(([id, s]) => s.active && (unit === "sagebrush-agents.slice" || idOf(unit) === id)).length;
      },
    },
  };
  const chain = {
    certValid: async () => { log.push(["certValid"]); return certValid; },
    grantValid: async () => { log.push(["grantValid"]); return grantValid; },
    markRevoked: () => { log.push(["markRevoked"]); },
    commit: () => { log.push(["commit"]); },
  };
  const store = await HostStore.open(join(tmp(), "state"));
  const holder = { barrier: null };
  const sup = new Supervisor({ store, fx, verify, bodyOf, fenceDir, chain, deadlines: { "adopt-retry": retryMs }, barrier: async (n, d) => { log.push(["barrier", n]); if (holder.barrier) await holder.barrier(n, d); } });
  return { sup, store, log, units, u, fenceDir, holder };
}
const cand = { state: { seq: 6 }, entries: [new Uint8Array(1)], fromSeq: 6 };
const adopt = (sup) => sup.submit({ kind: "chain-adopt", authority: "host", candidate: cand });

test("chain-adopt, both still valid: only the commit; nothing stopped", async () => {
  const x = await exec();
  await x.sup.recover();
  await x.sup.submit({ kind: "grant", bytes: grantBytes(1, [F.ids.agent]) });
  x.log.length = 0;
  const r = await adopt(x.sup);
  assert.deepEqual(r, { status: "adopted", seq: 6 });
  assert.deepEqual(x.log.filter((l) => l[0] !== "barrier"), [["certValid"], ["grantValid"], ["commit"]]);
  assert.equal(x.u(F.ids.agent).active, true);
});

test("chain-adopt, the certificate ended: the revoked marker FIRST, then all raised and every agent stopped, then the commit; nothing is served after", async () => {
  const x = await exec({ certValid: false });
  await x.sup.recover();
  await x.sup.submit({ kind: "grant", bytes: grantBytes(1, [F.ids.agent]) });
  assert.equal(x.u(F.ids.agent).active, true);
  x.log.length = 0;
  const r = await adopt(x.sup);
  assert.equal(r.status, "revoked");
  const order = x.log.filter((l) => ["markRevoked", "sys-stop", "commit", "grantValid"].includes(l[0])).map((l) => l[0]);
  assert.deepEqual(order, ["markRevoked", "sys-stop", "commit"], "no grant check after the certificate failed");
  assert.equal(x.u(F.ids.agent).active, false);
  assert.ok(existsSync(join(x.fenceDir, "all")), "all raised");
  assert.equal(x.sup.revoked, true);
  // Nothing more is served: a grant, a person's resume, even another adoption.
  assert.deepEqual(await x.sup.submit({ kind: "grant", bytes: grantBytes(2, [F.ids.agent]) }), { status: "refused", reason: "revoked" });
  assert.deepEqual(await x.sup.submit({ kind: "resume-all", authority: "person" }), { status: "refused", reason: "revoked" });
  assert.deepEqual(await adopt(x.sup), { status: "refused", reason: "revoked" });
  assert.equal(x.u(F.ids.agent).active, false);
});

test("chain-adopt, the grant ended: the expiry stop before the commit; only a NEWER valid grant lowers expiry and restarts", async () => {
  const x = await exec({ grantValid: false });
  await x.sup.recover();
  await x.sup.submit({ kind: "grant", bytes: grantBytes(1, [F.ids.agent]) });
  x.log.length = 0;
  const r = await adopt(x.sup);
  assert.equal(r.status, "expired");
  const order = x.log.filter((l) => ["sys-stop", "commit"].includes(l[0])).map((l) => l[0]);
  assert.deepEqual(order, ["sys-stop", "commit"]);
  assert.ok(existsSync(join(x.fenceDir, "expiry")));
  assert.equal(x.u(F.ids.agent).active, false);
  // The same grant again: held, nothing starts. A newer one lowers expiry (unexpire) and starts it.
  const same = await x.sup.submit({ kind: "grant", bytes: grantBytes(1, [F.ids.agent]) });
  assert.notEqual(same.status, "applied");
  assert.equal(x.u(F.ids.agent).active, false);
  const newer = await x.sup.submit({ kind: "grant", bytes: grantBytes(2, [F.ids.agent]) });
  assert.equal(newer.status, "applied", JSON.stringify(newer));
  assert.equal(existsSync(join(x.fenceDir, "expiry")), false);
  assert.equal(x.u(F.ids.agent).active, true);
});

test("chain-adopt, an unproven stop (a cgroup still non-empty, or one that can't be read), for the revoked and the expired candidate: no commit before the proof, exactly one after", async () => {
  for (const [branch, opts, barrierName, status] of [["revoked", { certValid: false }, "after_revoked_stop", "revoked"], ["expired", { grantValid: false }, "after_grant_stop", "expired"]]) {
    for (const how of ["nonempty", "throw"]) {
      // Stuck for the adoption's first two attempts.
      const x = await exec({ ...opts, stuck: (n) => (n < 2 ? how : null) });
      await x.sup.recover();
      await x.sup.submit({ kind: "grant", bytes: grantBytes(1, [F.ids.agent]) });
      x.log.length = 0;
      const commitsAt = [];
      let queued = null;
      x.holder.barrier = async (n) => {
        if (n !== barrierName) return;
        commitsAt.push(x.log.filter((l) => l[0] === "commit").length);
        // While the stop isn't proven, another input waits behind the adoption (it holds the queue).
        if (commitsAt.length === 1) queued = x.sup.submit({ kind: "grant", bytes: grantBytes(2, [F.ids.agent]) }).then((r) => ({ r, commits: x.log.filter((l) => l[0] === "commit").length }));
      };
      const r = await adopt(x.sup);
      assert.equal(r.status, status, `${branch}/${how}`);
      assert.equal(r.proven, true);
      assert.deepEqual(commitsAt, [0, 0, 0], `${branch}/${how}: three attempts, no commit before the proof`);
      assert.equal(x.log.filter((l) => l[0] === "commit").length, 1, "exactly one commit, after it");
      const q = await queued;
      assert.equal(q.commits, 1, "the queued input ran only after the proven stop and the commit");
      if (branch === "revoked") assert.deepEqual(q.r, { status: "refused", reason: "revoked" });
      assert.equal(x.u(F.ids.agent).active, branch === "expired" && q.r.status === "applied", "nothing runs again but what a newer grant restarts");
    }
  }
});

test("close during an adoption's unproven stop: nothing committed, the adoption resolves unproven, queued and later inputs refused", async () => {
  for (const opts of [{ certValid: false }, { grantValid: false }]) {
    const x = await exec({ ...opts, stuck: () => "nonempty" });
    await x.sup.recover();
    await x.sup.submit({ kind: "grant", bytes: grantBytes(1, [F.ids.agent]) });
    x.log.length = 0;
    let attempts = 0, closing = null, queued = null;
    x.holder.barrier = async (n) => {
      if (n !== "after_revoked_stop" && n !== "after_grant_stop") return;
      attempts += 1;
      if (attempts === 2) {
        queued = x.sup.submit({ kind: "stop-all", authority: "person" }).then(() => "ran", (e) => e.code);
        closing = x.sup.close();
      }
    };
    const r = await adopt(x.sup);
    assert.equal(r.proven, false, JSON.stringify(opts));
    assert.equal(x.log.filter((l) => l[0] === "commit").length, 0, "nothing committed");
    await closing;
    assert.equal(await queued, "in_progress");
    await assert.rejects(adopt(x.sup), (e) => e.code === "in_progress");
  }
});

test("close: every caller observes the same drain; a close that lands during an attempt ends the retry without its wait", async () => {
  // Two close() calls while an op is held: both resolve once it ends.
  const x = await exec();
  await x.sup.recover();
  let release, reached;
  const gate = new Promise((r) => { release = r; }), at = new Promise((r) => { reached = r; });
  x.holder.barrier = async (n) => { if (n === "after_fence_write") { x.holder.barrier = null; reached(); await gate; } };
  const running = x.sup.submit({ kind: "stop-all", authority: "person" });
  await at;
  const done = [];
  const first = x.sup.close().then(() => done.push("first")), second = x.sup.close().then(() => done.push("second"));
  release();
  await running;
  const bounded = (p) => Promise.race([p.then(() => true), new Promise((r) => setTimeout(() => r(false), 1000))]);
  assert.deepEqual([await bounded(first), await bounded(second)], [true, true], "both close() callers observe the drain");
  assert.deepEqual(done.sort(), ["first", "second"]);
  await x.sup.close();
  // Close during an unproven attempt (at its stop barrier, before the wait): the op ends at once, not after the retry
  // interval (an hour here).
  const y = await exec({ certValid: false, stuck: () => "nonempty", retryMs: 3_600_000 });
  await y.sup.recover();
  await y.sup.submit({ kind: "grant", bytes: grantBytes(1, [F.ids.agent]) });
  let closing = null;
  y.holder.barrier = async (n) => { if (n === "after_revoked_stop" && !closing) closing = y.sup.close(); };
  const t0 = Date.now();
  const r = await Promise.race([adopt(y.sup), new Promise((res) => setTimeout(() => res("waited"), 2000))]);
  assert.notEqual(r, "waited");
  assert.equal(r.proven, false);
  assert.ok(Date.now() - t0 < 2000);
  await closing;
});

test("the sync's lifetime: stop() while a scheduled sync is fetching arms nothing more; a restart's timers are its own", async () => {
  const h = await pairedHost();
  let release;
  const held = () => new Promise((r) => { release = () => r(new Response("no", { status: 500 })); });
  const set = [];
  let fire = null;
  const s = new ChainSync({ snapshot: h.chain, aud: AUD, fleet: FLEET, host: HOST, signer: h.keys.sign, gen: () => 1, submit: async () => ({}),
    origin: "https://dev.sagebrush.space", fetch: held, wall: () => NOW, timers: { set: (ms, fn) => { set.push(ms); fire = fn; return { ms }; }, clear: () => {} } });
  const settle = () => new Promise((r) => setTimeout(r, 20));
  // Start, fire the first sync, stop while it fetches, then let it finish: no timer armed for the stopped lifetime.
  s.start();
  fire();
  await settle();
  s.stop();
  release();
  await settle();
  assert.deepEqual(set, [0], "stop during the fetch: nothing re-armed");
  // Stop then restart while an old sync is still fetching: the old one's end arms nothing; the new one's arms the hour once.
  s.start();
  const fireOld = fire;
  fireOld();
  await settle();
  const releaseOld = release;
  s.stop();
  s.start({ first: 7 });
  const fireNew = fire;
  releaseOld();
  await settle();
  assert.deepEqual(set, [0, 0, 7], "the old lifetime's end armed nothing");
  fireNew();
  await settle();
  release();
  await settle();
  assert.deepEqual(set, [0, 0, 7, SYNC_EVERY_MS], "the new lifetime arms its hour, once");
  s.stop();
  // A start without a stop while a sync fetches: the old lifetime ends there too; only the new one arms.
  s.start();
  fire();
  await settle();
  const releaseOld2 = release;
  s.start({ first: 9 });
  const fireNew2 = fire;
  releaseOld2();
  await settle();
  assert.deepEqual(set.slice(4), [0, 9], "the replaced lifetime's end armed nothing");
  fireNew2();
  await settle();
  release();
  await settle();
  assert.deepEqual(set.slice(4), [0, 9, SYNC_EVERY_MS]);
  s.stop();
});

test("chain-adopt is an emergency: it runs before a QUEUED start, never preempting the op already running; host only; refused without the seam", async () => {
  const x = await exec({ certValid: false });
  await x.sup.recover();
  await x.sup.submit({ kind: "grant", bytes: grantBytes(1, [F.ids.agent]) });
  await x.sup.submit({ kind: "stop", authority: "person", agent: F.ids.agent });
  // Hold a running op (a person's stop of the agent, at its fence write), queue a resume, then the adoption.
  let release, reached;
  const gate = new Promise((r) => { release = r; }), at = new Promise((r) => { reached = r; });
  x.holder.barrier = async (n) => { if (n === "after_fence_write") { x.holder.barrier = null; reached(); await gate; } };
  const order = [];
  const running = x.sup.submit({ kind: "stop-all", authority: "person" }).then(() => order.push("running op"));
  await at;
  const resume = x.sup.submit({ kind: "resume", authority: "person", agent: F.ids.agent }).then((r) => { order.push(`resume:${r.status}`); });
  const adoption = adopt(x.sup).then((r) => { order.push(`adopt:${r.status}`); });
  release();
  await Promise.all([running, resume, adoption]);
  assert.deepEqual(order, ["running op", "adopt:revoked", "resume:refused"]);
  for (const authority of ["service", "person", "local"]) {
    await assert.rejects(x.sup.submit({ kind: "chain-adopt", authority, candidate: cand }), (e) => e.code === "not_granted");
  }
  const store = await HostStore.open(join(tmp(), "s2"));
  const plain = new Supervisor({ store, fx: {}, verify, bodyOf, fenceDir: join(tmp(), "f") });
  await assert.rejects(plain.submit({ kind: "chain-adopt", authority: "host", candidate: cand }), (e) => e.code === "bad_form");
});
