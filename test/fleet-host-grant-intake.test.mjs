// The grant intake (slice B, grant-intake d1 to d1r8): the catch-up order, the pairs bound to their grant and stored
// before the submit, the audit records around them, the accepted hint, rollbacks and forks, recovery's `kept`, pairOf,
// signed refusals, and the poller. The verifiers are fakes over canonical envelopes (the core's are tested on their
// own); the audit stream, the pair files and the hint are the real ones.
import assert from "node:assert/strict";
import fs, { mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach } from "node:test";
import { test } from "./host-linux-only.mjs";
import { FleetError, b64, canonText, enc, newId, sha256b64 } from "../lib/fleet/index.mjs";
import { auditAdapters, openAuditStream } from "../lib/fleet/host/audit-stream.mjs";
import { AcceptedHint, BACKOFF_MAX_MS, GrantIntake, GrantPoller, PAIR_FILE_MAX, PairFiles, POLL_MS, REFUSAL_EVERY_MS, grantReader, pairsDigest } from "../lib/fleet/host/grant-intake.mjs";
import { keyFromSeed } from "../lib/fleet/index.mjs";
import { realIo } from "../lib/fleet/host/store.mjs";
import { Supervisor } from "../lib/fleet/host/executor.mjs";
import { HostStore } from "../lib/fleet/host/host-store.mjs";
import { handleGrantRead } from "../lib/fleet/core/grant-service.mjs";

const UID = typeof process.getuid === "function" ? process.getuid() : -1; // (Linux-only rows; off Linux the file only loads)
const HOST = newId(), FP = b64(new Uint8Array(32).fill(3));
const key = keyFromSeed(new Uint8Array(32).fill(9));
const CERT = b64(new Uint8Array(32).fill(1));
const FLEET = newId();
const env = (body) => enc(canonText({ type: "t", body }));
const hashOf = (bytes) => sha256b64(bytes);

/** The fake service's world: grants by gen, each with its agents and pairs. */
function world() {
  const w = { grants: new Map(), reads: [], fail: new Map() };
  w.add = (gen, agents, moved = []) => {
    const grant = env({ gen, agents: agents.map((agent) => ({ agent })) });
    const h = hashOf(grant);
    const pairs = moved.map((m) => {
      const agent = typeof m === "string" ? m : m.agent;
      const t = { agent, gen, grant: h, to_host: HOST, to_host_key: FP, nonce: newId(), ...(m.transfer ?? {}) };
      const r = { agent: m.receiptAgent ?? agent, gen, ...(m.receipt ?? {}) };
      return { transfer: env(t), receipt: env(r) };
    });
    w.grants.set(gen, { gen, grant, pairs, hash: h });
    return w.grants.get(gen);
  };
  w.read = async (k) => {
    w.reads.push(k);
    if (w.fail.has(k ?? "newest")) return w.fail.get(k ?? "newest");
    const gen = k ?? Math.max(...w.grants.keys());
    const g = w.grants.get(gen);
    if (!g) return { refused: "no_grant" };
    return { read: { gen: g.gen, grant: g.grant, pairs: g.pairs } };
  };
  return w;
}

const OPEN = [];
afterEach(async () => { for (const st of OPEN.splice(0)) await st.close().catch(() => {}); });

/** An intake over a real anchored stream, real pair files and a fake executor at `applied`. */
async function setup(o = {}) {
  const root = o.root ?? mkdtempSync(join(tmpdir(), "sb-intake-")); // (o.root: the same host reopened, its stream included)
  const stream = await openAuditStream({ fleet: FLEET, aud: "https://dev.sagebrush.space", host: HOST, cert: CERT, chainSeq: () => 3, signer: key, keyFor: () => key.raw },
    { dir: join(root, "audit"), trustGenesis: o.anchored ?? true, refuseUnanchored: o.refuseUnanchored ?? false, ...(o.streamIo ? { io: o.streamIo } : {}) });
  OPEN.push(stream);
  const w = o.world ?? world();
  const ex = { gen: o.applied ?? 0, hash: o.appliedHash ?? null, submits: [], listed: new Map() };
  const adapters = auditAdapters(stream, { grantHashAt: (g) => (g === ex.gen ? ex.hash : null) });
  const log = [];
  const io = o.io ?? realIo;
  const files = new PairFiles(join(root, "transfers", "pairs"), { io, uid: UID });
  const hint = new AcceptedHint(join(root, "grants"));
  const timers = o.timers ?? { set: (ms, fn) => { const t = setTimeout(fn, ms); t.unref?.(); return t; }, clear: (t) => clearTimeout(t) };
  const intake = new GrantIntake({
    read: w.read, host: { id: HOST, fingerprint: FP },
    verify: (bytes) => {
      const b = JSON.parse(new TextDecoder().decode(bytes)).body;
      if (b.bad) throw new FleetError("bad_signature", "fake");
      return { body: b, hash: hashOf(bytes), digest: hashOf(bytes) };
    },
    verifyPair: async (pair) => {
      const t = JSON.parse(new TextDecoder().decode(pair.transfer)).body, r = JSON.parse(new TextDecoder().decode(pair.receipt)).body;
      if (t.bad || r.bad) throw new FleetError("bad_signature", "fake pair");
      if (o.verifyHold) await o.verifyHold();
      if (o.revoked?.has(t.agent)) throw new FleetError("device_removed", "its signer was removed since");
      return { transfer: t, receipt: r, transferHash: hashOf(pair.transfer) };
    },
    applied: () => ({ gen: ex.gen, hash: ex.hash }),
    listedSince: (agent) => ex.listed.get(agent) ?? null,
    submit: async (op) => {
      if (o.submitHold) await o.submitHold();
      log.push("submit");
      const b = JSON.parse(new TextDecoder().decode(op.bytes)).body;
      ex.submits.push(b.gen);
      if (o.submitAnswer) return o.submitAnswer(b.gen);
      ex.gen = b.gen; ex.hash = hashOf(op.bytes);
      for (const a of b.agents) if (!ex.listed.has(a.agent)) ex.listed.set(a.agent, b.gen);
      adapters.audit({ kind: "grant.apply", gen: b.gen, phase: "succeeded" });
      return { status: "applied", gen: b.gen };
    },
    stream, files, hint, timers,
    ...(o.checkPair ? { checkPair: o.checkPair } : {}), ...(o.superseded ? { superseded: o.superseded } : {}),
    barrier: async (name, info) => { log.push(name); if (o.barrier) await o.barrier(name, info); },
  });
  return { root, stream, w, ex, intake, files, hint, log, adapters };
}
const events = async (s) => {
  await s.stream.drain();
  const dir = join(s.root, "audit");
  return fs.readdirSync(dir).filter((n) => n.startsWith("epoch-")).sort().flatMap((n) => readFileSync(join(dir, n), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l).body));
};
const A = () => newId();

// ---- catch-up order (d1r2 T1, d1r5 T7)

test("catch-up: a = 3, N = 7 reads exactly [newest, 4, 5, 6] and submits exactly [4, 5, 6, 7]; a = N-1 one read one submit; a = N one read, none", async () => {
  const w = world();
  const ag = A();
  for (let g = 1; g <= 7; g++) w.add(g, [ag]);
  const s = await setup({ world: w, applied: 3, appliedHash: w.grants.get(3).hash });
  assert.equal((await s.intake.cycle()).status, "applied");
  assert.deepEqual(w.reads, [null, 4, 5, 6]);
  assert.deepEqual(s.ex.submits, [4, 5, 6, 7]);
  assert.deepEqual(s.hint.read(), { gen: 7, hash: w.grants.get(7).hash });
  w.reads.length = 0; s.ex.submits.length = 0;
  w.add(8, [ag]);
  await s.intake.cycle();
  assert.deepEqual([w.reads, s.ex.submits], [[null], [8]]);
  w.reads.length = 0; s.ex.submits.length = 0;
  assert.equal((await s.intake.cycle()).status, "current");
  assert.deepEqual([w.reads, s.ex.submits], [[null], []]);
});

test("a cold host (applied 0) at N = 5 reads [newest, 1, 2, 3, 4] and submits [1, 2, 3, 4, 5]", async () => {
  const w = world();
  for (let g = 1; g <= 5; g++) w.add(g, [A()]);
  const s = await setup({ world: w });
  await s.intake.cycle();
  assert.deepEqual(w.reads, [null, 1, 2, 3, 4]);
  assert.deepEqual(s.ex.submits, [1, 2, 3, 4, 5]);
});

test("a gap's no_grant ends the cycle there, nothing after it read; the next cycle resumes it", async () => {
  const w = world();
  for (let g = 1; g <= 4; g++) w.add(g, [A()]);
  w.fail.set(2, { refused: "no_grant" });
  const s = await setup({ world: w });
  const r = await s.intake.cycle();
  assert.deepEqual([r.status, w.reads, s.ex.submits], ["refused", [null, 1, 2], [1]]);
  w.fail.delete(2); w.reads.length = 0;
  await s.intake.cycle();
  assert.deepEqual([w.reads, s.ex.submits], [[null, 2, 3], [1, 2, 3, 4]]);
});

// ---- one generation: the order and the records (d1r3, d1r4 B-H1, d1r5 B-H8)

test("one generation's order: intent, then each pair temp+fsync+rename, ONE directory fsync, the pair.store records, the terminal, then the submit", async () => {
  const w = world();
  const [x, y] = [A(), A()];
  w.add(1, [x, y], [x, y]);
  const ops = [];
  const io = {
    open: (p, f, m) => { ops.push(p.endsWith("pairs") ? "open dir" : p.includes("/pairs/") ? "open temp" : `open ${p === s.root ? "root" : "transfers"}`); return realIo.open(p, f, m); },
    write: (fd, b, o, l) => { ops.push("write"); return realIo.write(fd, b, o, l); },
    fsync: (fd) => { ops.push("fsync"); return realIo.fsync(fd); },
    close: (fd) => realIo.close(fd),
    rename: (a, b) => { ops.push("rename"); return realIo.rename(a, b); },
  };
  let storedBeforeDirFsync = null;
  const s = await setup({ world: w, io, barrier: async (name) => { if (name === "after_dir_fsync") storedBeforeDirFsync = s.stream.latestPairStore(x); } });
  await s.intake.cycle();
  assert.equal(storedBeforeDirFsync, null, "no pair.store before the directory fsync");
  // (the new directories' entries first: transfers/ in the store root, pairs/ in transfers/, Codex review finding 3)
  assert.deepEqual(ops, ["open transfers", "fsync", "open root", "fsync",
    "open temp", "write", "fsync", "rename", "open temp", "write", "fsync", "rename", "open dir", "fsync"]);
  const ev = (await events(s)).filter((b) => b.op === "grant.intake" || b.op === "pair.store");
  assert.deepEqual(ev.map((b) => `${b.op}:${b.phase}`), ["grant.intake:authorized", "pair.store:succeeded", "pair.store:succeeded", "grant.intake:succeeded"]);
  assert.equal(ev[0].detail.grant_hash, w.grants.get(1).hash);
  for (const p of ev.slice(1, 3)) assert.deepEqual([p.detail.pair.action, p.intent], ["written", { epoch: 0, seq: ev[0].seq }]);
  assert.deepEqual(s.log.slice(-3), ["after_pair_store", "after_terminal", "submit"]);
  // the stored files: root's 0600, the directory 0700
  assert.equal(statSync(join(s.root, "transfers", "pairs", x)).mode & 0o777, 0o600);
  assert.equal(statSync(join(s.root, "transfers", "pairs")).mode & 0o777, 0o700);
});

test("pairs_digest is the ordered digest: the same for pairs in any arrival order", () => {
  const rows = [{ agent: "b", receipt_digest: "1", transfer_digest: "2" }, { agent: "a", receipt_digest: "3", transfer_digest: "4" }];
  assert.equal(pairsDigest(rows), pairsDigest([...rows].reverse()));
});

test("S1: a pair naming another grant, another gen, another host, an agent outside the grant, a receipt for another agent, or a second pair for one agent refuses the whole generation; the bad pair LAST of three; nothing written, nothing submitted", async () => {
  const cases = {
    "another grant": { transfer: { grant: b64(new Uint8Array(32).fill(7)) } },
    "another gen": { transfer: { gen: 9 } },
    "another host": { transfer: { to_host: newId() } },
    "another host key": { transfer: { to_host_key: b64(new Uint8Array(32).fill(8)) } },
    "a receipt for another agent": { receiptAgent: newId() },
    "a pair that doesn't verify": { transfer: { bad: true } },
  };
  for (const [what, spoil] of Object.entries(cases)) {
    const w = world();
    const ag = [A(), A(), A()];
    w.add(1, ag, [ag[0], ag[1], { agent: ag[2], ...spoil }]);
    const s = await setup({ world: w });
    const r = await s.intake.cycle();
    assert.equal(r.status, "fault", what);
    assert.deepEqual(s.ex.submits, [], what);
    assert.deepEqual(s.files.list(), [], `${what}: nothing written`);
    assert.ok(!(await events(s)).some((b) => b.op === "grant.intake" && b.phase === "authorized"), `${what}: no intent`);
  }
  // an agent the grant doesn't list
  const w = world();
  const [x, y] = [A(), A()];
  w.add(1, [x], [x, y]);
  const s = await setup({ world: w });
  assert.equal((await s.intake.cycle()).status, "fault");
  assert.deepEqual([s.ex.submits, s.files.list()], [[], []]);
  // two pairs for one agent
  const w2 = world();
  const z = A();
  w2.add(1, [z], [z, z]);
  const s2 = await setup({ world: w2 });
  assert.equal((await s2.intake.cycle()).reason, "bad_form");
  assert.deepEqual(s2.files.list(), []);
});

test("S2: a grant that doesn't verify, or names another gen, writes no pair (even one that verifies) and submits nothing", async () => {
  const w = world();
  const x = A();
  const g = w.add(1, [x], [x]);
  g.grant = env({ gen: 1, agents: [{ agent: x }], bad: true });
  const s = await setup({ world: w });
  assert.equal((await s.intake.cycle()).status, "fault");
  assert.deepEqual([s.ex.submits, s.files.list()], [[], []]);
  const w2 = world();
  const g2 = w2.add(1, [x], [x]);
  g2.grant = env({ gen: 2, agents: [{ agent: x }] });
  const s2 = await setup({ world: w2 });
  assert.equal((await s2.intake.cycle()).status, "fault");
  assert.deepEqual([s2.ex.submits, s2.files.list()], [[], []]);
});

test("S4: a = 3, N = 7 with gen 5 forked: submits exactly [4], nothing of 5 stored, 6 and 7 never read; the next cycle stops at 5 again", async () => {
  const w = world();
  const ag = A();
  for (let g = 1; g <= 7; g++) w.add(g, [ag]);
  const moved = A();
  const g5 = w.add(5, [ag, moved], [{ agent: moved, transfer: { grant: b64(new Uint8Array(32).fill(5)) } }]);
  void g5;
  const s = await setup({ world: w, applied: 3, appliedHash: w.grants.get(3).hash });
  const r = await s.intake.cycle();
  assert.equal(r.status, "fault");
  assert.deepEqual([w.reads, s.ex.submits, s.files.list()], [[null, 4, 5], [4], []]);
  w.reads.length = 0;
  await s.intake.cycle();
  assert.deepEqual(w.reads, [null, 5]);
});

test("T2/S3: the newest below the applied gen is a rollback (nothing read further, nothing submitted); a ?gen=k answer for another gen is a fork", async () => {
  const w = world();
  w.add(1, [A()]); w.add(2, [A()]);
  const s = await setup({ world: w, applied: 5, appliedHash: b64(new Uint8Array(32).fill(4)) });
  const r = await s.intake.cycle();
  assert.deepEqual([r.status, r.kind, s.ex.submits], ["fault", "grant_rollback", []]);
  const w2 = world();
  w2.add(1, [A()]); w2.add(2, [A()]); w2.add(3, [A()]);
  w2.fail.set(2, { read: { gen: 3, grant: w2.grants.get(3).grant, pairs: [] } });
  const s2 = await setup({ world: w2, applied: 1, appliedHash: w2.grants.get(1).hash });
  const r2 = await s2.intake.cycle();
  assert.deepEqual([r2.status, r2.kind, s2.ex.submits], ["fault", "grant_fork", []]);
});

test("k == applied with another hash is a fork, every cycle; with the same hash, current", async () => {
  const w = world();
  w.add(1, [A()]);
  const s = await setup({ world: w, applied: 1, appliedHash: b64(new Uint8Array(32).fill(2)) });
  assert.equal((await s.intake.cycle()).kind, "grant_fork");
  assert.equal((await s.intake.cycle()).kind, "grant_fork");
  const s2 = await setup({ world: w, applied: 1, appliedHash: w.grants.get(1).hash });
  assert.equal((await s2.intake.cycle()).status, "current");
});

test("T5: the accepted file is a hint: one above the executor's gen is a fault with no read; one below (an old reinstalled file, or a crash before its write) is rewritten, with no re-read of old generations", async () => {
  const w = world();
  for (let g = 1; g <= 4; g++) w.add(g, [A()]);
  const s = await setup({ world: w, applied: 2, appliedHash: w.grants.get(2).hash });
  s.hint.write({ gen: 4, hash: "x" });
  const r = await s.intake.cycle();
  assert.deepEqual([r.kind, w.reads], ["grant_rollback", []]);
  s.hint.write({ gen: 0, hash: null });
  await s.intake.cycle();
  assert.deepEqual([w.reads, s.ex.submits], [[null, 3], [3, 4]]);
});

// ---- the stored pairs: kept, replaced, conflicts (d1 §2.2, d1r2 T4, d1r5 T6)

test("a newer transfer of an agent replaces its older stored pair (written, replaces naming the old gen and digest); the older never overwrites the newer", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  w.add(2, [x], [x]);
  const s = await setup({ world: w });
  await s.intake.cycle();
  const ps = (await events(s)).filter((b) => b.op === "pair.store");
  assert.deepEqual(ps.map((b) => [b.gen, b.detail.pair.action]), [[1, "written"], [2, "written"]]);
  assert.deepEqual(ps[1].detail.pair.replaces, { gen: 1, transfer_digest: hashOf(w.grants.get(1).pairs[0].transfer) });
  assert.equal(PairFiles.genOf(await s.intake.pairOf(x)), 2);
});

test("pair_conflict: a stored pair at the SAME gen with other bytes refuses the generation; the stored pair is untouched", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const s = await setup({ world: w });
  // another valid-looking pair for x at gen 1 already on disk (other nonce)
  const other = { transfer: env({ agent: x, gen: 1, grant: w.grants.get(1).hash, to_host: HOST, to_host_key: FP, nonce: newId() }), receipt: env({ agent: x, gen: 1 }) };
  s.files.ensure();
  s.files.stage(x, PairFiles.textOf(other)); s.files.syncDir();
  const before = readFileSync(join(s.root, "transfers", "pairs", x), "utf8");
  const r = await s.intake.cycle();
  assert.deepEqual([r.kind, s.ex.submits], ["pair_conflict", []]);
  assert.equal(readFileSync(join(s.root, "transfers", "pairs", x), "utf8"), before);
});

// ---- crashes and recovery (d1r5 T6, B-H8; d1r6; d1r7; d1r8 N11)

test("a failure after the pair writes and before the terminal: no submit; the NEXT intake of k records the pair kept under a new op with reconciles, then submits", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  let crash = true;
  const s = await setup({ world: w, barrier: async (name) => { if (name === "after_dir_fsync" && crash) { crash = false; throw new Error("crash"); } } });
  const r = await s.intake.cycle();
  assert.equal(r.status, "fault");
  assert.deepEqual(s.ex.submits, []);
  await s.intake.cycle();
  assert.deepEqual(s.ex.submits, [1]);
  const ev = await events(s);
  const intents = ev.filter((b) => b.op === "grant.intake" && b.phase === "authorized");
  const ps = ev.filter((b) => b.op === "pair.store");
  assert.equal(intents.length, 2);
  assert.deepEqual(ev.filter((b) => b.op === "grant.intake" && b.intent?.seq === intents[0].seq).map((b) => b.phase), ["unknown_effect"]);
  assert.deepEqual(ps.map((b) => [b.detail.pair.action, b.detail.reconciles]), [["kept", { epoch: 0, seq: intents[0].seq }]]);
  assert.ok(await s.intake.pairOf(x));
});

test("recovery (d1r6/d1r7): a stored pair with no record that binds to the grant its agent was listed in since, as the stream shows it applied, is recorded kept and pairOf returns it; an older genuine pair (moved at 5 and again at 8, the file holds 5) is not", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const s = await setup({ world: w });
  await s.intake.cycle(); // applied 1, pair written, records present
  // lose the stream's records: a fresh stream over a fresh dir (the pair file stays)
  const s2 = await setup({ world: w, applied: 1, appliedHash: w.grants.get(1).hash });
  s2.ex.listed.set(x, 1);
  s2.adapters.audit({ kind: "grant.apply", gen: 1, phase: "succeeded" }); // the stream shows gen 1 applied
  await s2.stream.drain();
  fs.mkdirSync(join(s2.root, "transfers", "pairs"), { recursive: true, mode: 0o700 });
  fs.copyFileSync(join(s.root, "transfers", "pairs", x), join(s2.root, "transfers", "pairs", x));
  fs.chmodSync(join(s2.root, "transfers", "pairs", x), 0o600);
  assert.equal(await s2.intake.pairOf(x), null, "no record yet: null (P1)");
  assert.deepEqual(await s2.intake.recover(), [x]);
  assert.ok(await s2.intake.pairOf(x), "kept, then returned");
  // the gen 5 / gen 8 case: listed since 8, the file holds 5
  const w5 = world();
  const y = A();
  for (let g = 1; g <= 8; g++) w5.add(g, [y], g === 5 || g === 8 ? [y] : []);
  const s5 = await setup({ world: w5 });
  await s5.intake.cycle();
  const s6 = await setup({ world: w5, applied: 8, appliedHash: w5.grants.get(8).hash });
  s6.ex.listed.set(y, 8);
  s6.adapters.audit({ kind: "grant.apply", gen: 8, phase: "succeeded" });
  await s6.stream.drain();
  s6.files.ensure();
  const p5 = w5.grants.get(5).pairs[0];
  s6.files.stage(y, PairFiles.textOf(p5)); s6.files.syncDir();
  assert.deepEqual(await s6.intake.recover(), [], "pair 5 doesn't bind to gen 8: not reconciled");
  assert.equal(await s6.intake.pairOf(y), null);
  s6.files.stage(y, PairFiles.textOf(w5.grants.get(8).pairs[0])); s6.files.syncDir();
  assert.deepEqual(await s6.intake.recover(), [y], "pair 8 does");
});

test("recovery never blesses a rollback: a file rolled back to an older valid pair under a newer record, or the same gen with other bytes, is not reconciled; pairOf null", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]); w.add(2, [x], [x]);
  const s = await setup({ world: w });
  await s.intake.cycle(); // pair 2 recorded last
  s.files.stage(x, PairFiles.textOf(w.grants.get(1).pairs[0])); s.files.syncDir(); // rolled back to pair 1
  assert.deepEqual(await s.intake.recover(), []);
  assert.equal(await s.intake.pairOf(x), null);
});

// ---- pairOf (d1 §3, d1r2 N4/N5, d1r4 B-H6)

test("pairOf: the intaken pair byte-identical; null for a tampered file, a symlink, a file over the bound, a foreign mode, or no record", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const s = await setup({ world: w });
  await s.intake.cycle();
  const p = await s.intake.pairOf(x);
  assert.deepEqual([Buffer.from(p.transfer), Buffer.from(p.receipt)], [Buffer.from(w.grants.get(1).pairs[0].transfer), Buffer.from(w.grants.get(1).pairs[0].receipt)]);
  assert.equal(await s.intake.pairOf(A()), null, "no file");
  const f = join(s.root, "transfers", "pairs", x);
  const good = readFileSync(f);
  writeFileSync(f, good.toString().replace(/"nonce":"[a-z2-7]+"/, `"nonce":"${newId()}"`)); fs.chmodSync(f, 0o600);
  assert.equal(await s.intake.pairOf(x), null, "tampered");
  fs.rmSync(f); symlinkSync(join(s.root, "elsewhere"), f);
  assert.equal(await s.intake.pairOf(x), null, "a symlink");
  fs.rmSync(f); writeFileSync(f, "x".repeat(PAIR_FILE_MAX + 1), { mode: 0o600 });
  assert.equal(await s.intake.pairOf(x), null, "over the bound");
  fs.rmSync(f); writeFileSync(f, good, { mode: 0o644 }); fs.chmodSync(f, 0o644);
  assert.equal(await s.intake.pairOf(x), null, "not 0600");
  fs.chmodSync(f, 0o600);
  assert.ok(await s.intake.pairOf(x), "restored");
});

// ---- audit: unanchored, refusals (d1r4 B-H3, d1r5 N8, d1r8 N13)

test("a stream that refuses the intake's intent (unanchored with refuseUnanchored, the rule once the upload slice lands): nothing written, nothing submitted", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const s = await setup({ world: w, anchored: false, refuseUnanchored: true });
  const r = await s.intake.cycle();
  assert.deepEqual([r.status, r.reason, s.ex.submits, s.files.list()], ["fault", "audit_unavailable", [], []]);
});

test("an unanchored stream by default (ruling Dec 1 2026): the intake runs, its pair stored and audited, the grant submitted; the stream's health says unanchored", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const s = await setup({ world: w, anchored: false });
  const r = await s.intake.cycle();
  assert.deepEqual([r.status, s.ex.submits, s.files.list()], ["applied", [1], [x]]);
  assert.equal(s.stream.health().state, "degraded_audit");
});

test("refusals: two for one (gen, reason) within 10 s give ONE signed record with count 2; a third after the window gives a new record with its own count", async () => {
  const pending = [];
  const timers = { set: (ms, fn) => { pending.push({ ms, fn }); return pending.length; }, clear: () => {} };
  const w = world();
  w.add(1, [A()]); w.add(2, [A()]);
  w.fail.set(1, { refused: "stale_generation" });
  const s = await setup({ world: w, timers });
  await s.intake.cycle(); await s.intake.cycle();
  assert.equal(pending.length, 1);
  assert.equal(pending[0].ms, REFUSAL_EVERY_MS);
  pending.shift().fn();
  await s.intake.cycle();
  pending.shift().fn();
  const rs = (await events(s)).filter((b) => b.phase === "refused");
  assert.deepEqual(rs.map((b) => [b.gen, b.reason, b.detail.refusal.count]), [[1, "stale_generation", 2], [1, "stale_generation", 1]]);
});

test("transport failures are health only: no signed record", async () => {
  const w = world();
  w.add(1, [A()]);
  w.fail.set("newest", { transport: "timeout" });
  const pending = [];
  const s = await setup({ world: w, timers: { set: (ms, fn) => { pending.push(fn); return 1; }, clear: () => {} } });
  assert.equal((await s.intake.cycle()).status, "transport");
  assert.equal(pending.length, 0);
});

// ---- the poller (d1 §1, d1r2 N1/N2)

test("the poller: one cycle at a time; three nudges during a cycle give exactly one more; backoff doubles from the poll to its cap, a retry_after longer than it is honoured; stop starts no read afterwards", async () => {
  const sets = [];
  const timers = { set: (ms, fn) => { sets.push({ ms, fn }); return sets.length; }, clear: () => {} };
  let release, cycles = 0, answer = { status: "applied" };
  const intake = { cycle: () => { cycles += 1; return new Promise((r) => { release = () => r(answer); }); }, stop: () => {} };
  const p = new GrantPoller(intake, { timers });
  p.start();
  sets.shift().fn();
  assert.equal(cycles, 1);
  p.nudge(); p.nudge(); p.nudge();
  release(); await new Promise((r) => setImmediate(r));
  assert.equal(sets.at(-1).ms, 0, "one more right after");
  sets.shift().fn();
  assert.equal(cycles, 2);
  answer = { status: "transport", cls: "timeout" };
  const delays = [];
  for (let i = 0; i < 6; i++) { release(); await new Promise((r) => setImmediate(r)); delays.push(sets.at(-1).ms); sets.shift().fn(); }
  assert.deepEqual(delays.slice(0, 5), [POLL_MS, 2 * POLL_MS, 4 * POLL_MS, 8 * POLL_MS, BACKOFF_MAX_MS]);
  answer = { status: "transport", cls: "rate", retryAfterMs: 2 * BACKOFF_MAX_MS };
  release(); await new Promise((r) => setImmediate(r));
  assert.equal(sets.at(-1).ms, 2 * BACKOFF_MAX_MS, "retry_after honoured");
  const n = cycles;
  await Promise.race([p.stop(), Promise.resolve()]);
  for (const s of sets.splice(0)) s.fn();
  assert.equal(cycles, n, "no cycle after stop");
});

// ---- AUDIT A-H1/A-H3 on the first head: durable presence for kept pairs; pairOf re-verifies at use

test("A-H1: a crash after a pair's rename and before the directory fsync; the retry finds it byte-identical (kept) and STILL fsyncs the directory before any pair.store; with that fsync failing, no pair.store and no submit", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  let crash = true, dirFsyncFails = false;
  const ops = [];
  const io = {
    open: (p, f, m) => { const fd = realIo.open(p, f, m); if (p.endsWith("pairs")) dirFds.add(fd); return fd; },
    write: (fd, b, o2, l) => realIo.write(fd, b, o2, l),
    fsync: (fd) => { if (dirFds.has(fd)) { ops.push("dir fsync"); if (dirFsyncFails) throw Object.assign(new Error("EIO"), { code: "EIO" }); } return realIo.fsync(fd); },
    close: (fd) => { dirFds.delete(fd); return realIo.close(fd); },
    rename: (a, b) => realIo.rename(a, b),
  };
  const dirFds = new Set();
  let s;
  s = await setup({ world: w, io, barrier: async (name) => {
    if (name === "after_pair_rename" && crash) { crash = false; throw new Error("crash after the rename"); }
    if (name === "after_pair_store") ops.push("pair.store");
  } });
  assert.equal((await s.intake.cycle()).status, "fault");
  assert.deepEqual([ops, s.ex.submits], [[], []], "the first attempt: renamed, never fsynced, nothing recorded or submitted");
  assert.ok(s.files.read(x)?.pair, "the file is visible");
  // the retry, with the directory fsync failing: the kept pair is never asserted
  dirFsyncFails = true;
  assert.equal((await s.intake.cycle()).status, "fault");
  assert.deepEqual([ops, s.ex.submits], [["dir fsync"], []]);
  assert.ok(!(await events(s)).some((b) => b.op === "pair.store"), "no pair.store without the barrier");
  assert.ok(s.files.read(x)?.pair, "the file remains");
  // the disk recovers: the barrier, then kept, then the submit
  dirFsyncFails = false;
  await s.intake.cycle();
  assert.deepEqual([ops, s.ex.submits], [["dir fsync", "dir fsync", "pair.store"], [1]]);
  const ps = (await events(s)).filter((b) => b.op === "pair.store");
  assert.deepEqual(ps.map((b) => b.detail.pair.action), ["kept"]);
});

test("A-H3: pairOf re-verifies at use: a pair whose signer was removed since, or one the host's own checks refuse (another host, a grant not accepted), is null, naming the agent and gen in health", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const revoked = new Set();
  let refuseHost = false;
  const s = await setup({ world: w, revoked, checkPair: () => { if (refuseHost) throw new FleetError("not_granted", "another host"); return { first: true }; } });
  await s.intake.cycle();
  assert.ok(await s.intake.pairOf(x), "verifies now");
  revoked.add(x);
  assert.equal(await s.intake.pairOf(x), null, "its signer removed since storage");
  assert.match(s.intake.health().pairs[x], /^gen 1: the pair no longer verifies \(device_removed\)/);
  revoked.delete(x); refuseHost = true;
  assert.equal(await s.intake.pairOf(x), null, "refused by the host's own checks");
  assert.match(s.intake.health().pairs[x], /^gen 1: refused for this host \(not_granted\)/);
  refuseHost = false;
  assert.ok(await s.intake.pairOf(x));
});

test("A-H2: the poller's stop resolves only after the cycle in flight has settled", async () => {
  const sets = [];
  const timers = { set: (ms, fn) => { sets.push(fn); return sets.length; }, clear: () => {} };
  let release;
  const intake = { cycle: () => new Promise((r) => { release = () => r({ status: "applied" }); }), stop: () => {} };
  const p = new GrantPoller(intake, { timers });
  p.start();
  sets.shift()();
  let settled = false;
  const stopping = p.stop().then(() => { settled = true; });
  await new Promise((r) => setImmediate(r));
  assert.equal(settled, false, "still in flight");
  release();
  await stopping;
  assert.equal(settled, true);
});

test("a stale temp file, or a link planted at the temp name, is removed and never followed: the pair is written through a fresh O_EXCL|O_NOFOLLOW file and the link's target is untouched", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const s = await setup({ world: w });
  s.files.ensure();
  const target = join(s.root, "outside");
  writeFileSync(target, "untouched");
  symlinkSync(target, join(s.root, "transfers", "pairs", `.${x}.${process.pid}.tmp`));
  await s.intake.cycle();
  assert.deepEqual(s.ex.submits, [1]);
  assert.equal(readFileSync(target, "utf8"), "untouched");
  assert.ok(await s.intake.pairOf(x));
});

// ---- rows added in the TESTS review: the binding to the arrival gen, one field at a time, and a cleared fault

test("N14: moved once at 5 and stayed through 8: no new pair needed, pairOf is the gen-5 pair; and after the records are lost, recovery keeps it (L = 5, not the applied 8)", async () => {
  const w = world(); const y = A();
  for (let g = 1; g <= 8; g++) w.add(g, g >= 5 ? [y] : [A()], g === 5 ? [y] : []);
  const s = await setup({ world: w });
  await s.intake.cycle();
  assert.deepEqual(s.ex.submits.length >= 1, true);
  const p = await s.intake.pairOf(y);
  assert.ok(p, "the gen-5 pair stands at applied 8");
  assert.deepEqual(Buffer.from(p.transfer), Buffer.from(w.grants.get(5).pairs[0].transfer));
  // lose the pair records but keep the stream's applied grants: a fresh intake over the same stream dir and files
  const s2 = await setup({ world: w, applied: 8, appliedHash: w.grants.get(8).hash });
  s2.ex.listed.set(y, 5);
  for (let g = 1; g <= 8; g++) { s2.ex.gen = g; s2.ex.hash = w.grants.get(g).hash; s2.adapters.audit({ kind: "grant.apply", gen: g, phase: "succeeded" }); }
  await s2.stream.drain();
  s2.files.ensure(); s2.files.stage(y, PairFiles.textOf(w.grants.get(5).pairs[0])); s2.files.syncDir();
  assert.deepEqual(await s2.intake.recover(), [y], "pair 5 binds to L = 5");
});

test("C4: a rollback's fault clears from health once the service catches up past the applied gen", async () => {
  const w = world();
  w.add(1, [A()]); w.add(2, [A()]);
  const s = await setup({ world: w, applied: 3, appliedHash: b64(new Uint8Array(32).fill(4)) });
  const r = await s.intake.cycle();
  assert.equal(r.kind, "grant_rollback");
  assert.ok(s.intake.health().faults.grant_rollback, "health names it");
  // the service catches up: grant 3 with the applied hash's grant, then 4
  const g3 = w.add(3, [A()]);
  s.ex.hash = g3.hash;
  w.add(4, [A()]);
  const r2 = await s.intake.cycle();
  assert.notEqual(r2.status, "fault", JSON.stringify(r2));
  assert.equal(s.intake.health().faults.grant_rollback, undefined, "cleared");
});

test("T3: recovery refuses a pair that differs from L's binding in ONE field: the grant hash, the gen, or the host key", async () => {
  for (const [what, transfer] of [["grant", { grant: b64(new Uint8Array(32).fill(9)) }], ["gen", { gen: 7 }], ["host key", { to_host_key: b64(new Uint8Array(32).fill(5)) }]]) {
    const w = world(); const y = A();
    w.add(8, [y], [{ agent: y, transfer }]);
    const s2 = await setup({ world: w, applied: 8, appliedHash: w.grants.get(8).hash });
    s2.ex.listed.set(y, 8);
    s2.adapters.audit({ kind: "grant.apply", gen: 8, phase: "succeeded" });
    await s2.stream.drain();
    s2.files.ensure(); s2.files.stage(y, PairFiles.textOf(w.grants.get(8).pairs[0])); s2.files.syncDir();
    assert.deepEqual(await s2.intake.recover(), [], "a pair whose " + what + " isn't L's: not reconciled");
    assert.equal(await s2.intake.pairOf(y), null, what);
  }
});

// ---- Codex review at ea6757f3 (findings 1 and 2)

test("finding 1: the executor's grant.apply success (its records as fleet-host-executor's first-grant row shows them), through the audit adapter, closes the intent and names the grant's hash; a reopened stream's appliedGrantHash serves it", async () => {
  const audits = [];
  const w = world();
  w.add(1, [A()]);
  const s = await setup({ world: w });
  const h = w.grants.get(1).hash;
  const adapters = auditAdapters(s.stream, { grantHashAt: (g) => (g === 1 ? h : null) });
  await adapters.appendIntent({ kind: "grant.apply", gen: 1 });
  adapters.audit({ kind: "grant.apply", gen: 1, phase: "succeeded" });
  audits.push(...(await events(s)).filter((b) => b.op === "grant.apply"));
  assert.deepEqual(audits.map((b) => [b.phase, b.detail?.grant_hash ?? null, Boolean(b.intent)]), [["authorized", null, false], ["succeeded", h, true]]);
  await s.stream.close();
  const s2 = await setup({ world: w, root: s.root });
  assert.equal(s2.stream.appliedGrantHash(1), h);
  assert.deepEqual(s2.stream.recoveredIntents().filter((x) => x.op === "grant.apply"), [], "the intent closed by its success");
});

test("finding 2: a restart after the pair.store records are durable but before the intake's terminal: the grant.intake intent is still open (recovered), so the next intake reconciles it", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const s = await setup({ world: w, barrier: async (name) => { if (name === "after_pair_store") throw new Error("crash"); } });
  assert.equal((await s.intake.cycle()).status, "fault");
  const ev = await events(s);
  const intent = ev.find((b) => b.op === "grant.intake" && b.phase === "authorized");
  assert.ok(ev.some((b) => b.op === "pair.store" && b.intent?.seq === intent.seq), "the pair.store names the intent");
  assert.ok(!ev.some((b) => b.op === "grant.intake" && b.intent?.seq === intent.seq), "no terminal");
  await s.stream.close();
  // (the reopened stream is unanchored until an external checkpoint exists; its recovery still reads every record)
  const s2 = await setup({ world: w, root: s.root });
  const open = s2.stream.recoveredIntents().filter((r) => r.op === "grant.intake");
  assert.deepEqual(open.map((r) => [r.gen, r.seq]), [[1, intent.seq]], "still open after the restart");
});

// ---- the Codex hold at b30df53

test("the poller: a nudge before start() runs no cycle (the pair recovery comes first); start() then runs one at once, and after it the periodic timer stays armed", async () => {
  const sets = [];
  const timers = { set: (ms, fn) => { sets.push({ ms, fn }); return sets.length; }, clear: () => {} };
  let release, cycles = 0;
  const intake = { cycle: () => { cycles += 1; return new Promise((r) => { release = () => r({ status: "current" }); }); }, stop: () => {} };
  const p = new GrantPoller(intake, { timers });
  p.nudge();
  assert.equal(sets.length, 0, "nothing armed before start");
  assert.equal(cycles, 0);
  p.start({ first: POLL_MS });
  assert.equal(sets.at(-1).ms, 0, "the early nudge makes the first cycle immediate");
  sets.shift().fn();
  assert.equal(cycles, 1);
  release(); await new Promise((r) => setImmediate(r));
  assert.equal(sets.length, 1, "the periodic timer is armed");
  assert.equal(sets[0].ms, POLL_MS);
  sets.shift().fn();
  assert.equal(cycles, 2, "and it reads again");
});

test("the poller: stopped and started again while a cycle is in flight, the new life's cycle waits for it, then runs; the timer stays armed", async () => {
  const sets = [];
  const timers = { set: (ms, fn) => { sets.push({ ms, fn }); return sets.length; }, clear: () => {} };
  let release, cycles = 0;
  const intake = { cycle: () => { cycles += 1; return new Promise((r) => { release = () => r({ status: "current" }); }); }, stop: () => {} };
  const p = new GrantPoller(intake, { timers });
  p.start();
  sets.shift().fn();
  const first = release;
  p.stop();
  p.start();
  sets.shift().fn();
  assert.equal(cycles, 1, "no second cycle while the first is in flight");
  first(); await new Promise((r) => setImmediate(r));
  assert.equal(sets.length, 1);
  assert.equal(sets[0].ms, 0, "the new life's cycle right after");
  sets.shift().fn();
  assert.equal(cycles, 2);
  release(); await new Promise((r) => setImmediate(r));
  assert.equal(sets.at(-1).ms, POLL_MS, "then the periodic timer");
});

test("health: a transport timeout clears at the next read that answers; a rate limit and an unavailable service show as transport (health only), and clear the same way", async () => {
  const w = world();
  w.add(1, [A()]);
  const s = await setup({ world: w });
  assert.equal((await s.intake.cycle()).status, "applied");
  for (const fail of [{ transport: "timeout" }, { refused: "rate", retryAfterMs: 5000 }, { refused: "unavailable" }]) {
    w.fail.set("newest", fail);
    assert.equal((await s.intake.cycle()).status, "transport");
    const f = s.intake.health().faults.transport;
    assert.ok(f, `health names it: ${JSON.stringify(fail)}`);
    assert.equal(f.reason, fail.transport ?? fail.refused);
    w.fail.delete("newest");
    assert.equal((await s.intake.cycle()).status, "current");
    assert.equal(s.intake.health().faults.transport, undefined, "cleared after the read answers");
  }
});

// ---- the Codex hold at 28623b9

/** The fake systemd and broker under a REAL executor (the effects fleet-host-executor's fake lists, no kill or sweep). */
function executorFx(over = {}) {
  const units = {}, acks = [];
  const u = (id) => (units[id] ??= { active: false, masked: false });
  const fx = {
    units, acks,
    appendIntent: async () => {}, audit: () => {},
    brokerGen: async () => {}, brokerRevoke: async () => {},
    stopUnit: async (id) => { u(id).active = false; }, procCount: async (id) => (u(id).active ? 1 : 0),
    mask: async (id) => { u(id).masked = true; }, unmask: async (id) => { u(id).masked = false; },
    provision: async () => {}, writeUnit: async () => {}, daemonReload: async () => {},
    systemdVersion: async () => "systemd 255 (255.4-1ubuntu8.19)\n+PAM +AUDIT\n",
    start: async (id) => { if (u(id).masked) throw new Error("masked"); u(id).active = true; },
    isActive: async (id) => u(id).active, publishMap: async () => {}, sendAck: async (g, ack) => { acks.push([g, ack]); },
    sys: { stop: () => {}, jobs: () => [], cancel: () => {}, rootUnits: () => [], activeAgentUnits: () => [], procCount: () => 0 },
  };
  return Object.assign(fx, over);
}

test("hold 1: an accepted grant whose application failed on a host step (a one-time daemon reload failure) is submitted again at the next cycle, the same bytes; the REAL executor redoes the remaining steps and reaches applied, acknowledged", async () => {
  const x = A();
  const grant = env({ gen: 1, agents: [{ agent: x, tags: [], config: { x: 1 } }] });
  const w = { reads: [], read: async (k) => { w.reads.push(k); return { read: { gen: 1, grant, pairs: [] } }; } };
  const root = mkdtempSync(join(tmpdir(), "sb-intake-ex-"));
  const store = await HostStore.open(join(root, "state"));
  let reloadFails = true;
  const fx = executorFx({ daemonReload: async () => { if (reloadFails) { reloadFails = false; throw Object.assign(new Error("EIO"), { code: "EIO" }); } } });
  const verify = (bytes) => { const b = JSON.parse(new TextDecoder().decode(bytes)).body; return { body: b, hash: hashOf(bytes), digest: hashOf(bytes) }; };
  const sup = new Supervisor({ store, fx, verify, bodyOf: (bytes) => verify(bytes).body, fenceDir: join(root, "fence") });
  fs.mkdirSync(join(root, "fence"));
  const submits = [];
  const s = await setup({ world: w });
  const intake = new GrantIntake({
    read: w.read, host: { id: HOST, fingerprint: FP }, verify, verifyPair: async () => { throw new Error("no pairs here"); },
    applied: () => { const h = store.grants.highwater; return { gen: h.gen, hash: h.gen > 0 ? store.grants.hashAt(h.gen) : null, applying: store.grants.pending().phase === "applying" }; },
    listedSince: (a) => store.grants.record(a)?.listed_since ?? null,
    submit: async (op) => { submits.push(op.kind); return sup.submit(op); },
    stream: s.stream, files: s.files, hint: s.hint,
  });
  try {
    const r1 = await intake.cycle();
    assert.deepEqual([r1.status, r1.kind, store.grants.pending().phase], ["fault", "submit", "applying"], JSON.stringify(r1));
    // the host error cleared; the service serves the same grant
    const r2 = await intake.cycle();
    assert.deepEqual([w.reads.length, submits.length], [2, 2], "read twice, submitted twice");
    assert.equal(store.grants.pending().phase, "applied");
    assert.deepEqual([r2.status, r2.gen], ["applied", 1]);
    // (the redo's acknowledgement, then the re-apply's re-send of it: the executor's byte-identical re-apply)
    assert.ok(fx.acks.length >= 1 && fx.acks.every((a) => a[0] === 1), JSON.stringify(fx.acks));
    assert.equal(intake.health().faults.submit, undefined, "the submit fault cleared");
    // applied: the next cycle is current, nothing submitted
    assert.equal((await intake.cycle()).status, "current");
    assert.equal(submits.length, 2);
  } finally { await sup.close?.(); store.close(); }
});

test("hold 2: a pair recovery's kept record, its fsync held then failing with EIO: pairOf is null while the fsync is pending, null after the stream fails closed, and recover() reports the record not durable", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const s = await setup({ world: w });
  await s.intake.cycle(); // applied 1, the pair written
  // a fresh stream (the records lost) whose fsync can be held, then failed
  let hold = null, held = false;
  const streamIo = {
    open: (p, f, m) => fs.promises.open(p, f, m), write: (fh, buf) => fh.write(buf, 0, buf.length, null), close: (fh) => fh.close(),
    fsync: async (fh) => { if (hold) { const h = hold; held = true; await h.gate; throw Object.assign(new Error("EIO"), { code: "EIO" }); } return fh.datasync(); },
  };
  const s2 = await setup({ world: w, applied: 1, appliedHash: w.grants.get(1).hash, streamIo });
  s2.ex.listed.set(x, 1);
  s2.adapters.audit({ kind: "grant.apply", gen: 1, phase: "succeeded" });
  await s2.stream.drain();
  fs.mkdirSync(join(s2.root, "transfers", "pairs"), { recursive: true, mode: 0o700 });
  fs.copyFileSync(join(s.root, "transfers", "pairs", x), join(s2.root, "transfers", "pairs", x));
  fs.chmodSync(join(s2.root, "transfers", "pairs", x), 0o600);
  let release;
  hold = { gate: new Promise((r) => { release = r; }) };
  const recovering = s2.intake.recover();
  try {
    for (let i = 0; i < 200 && !held; i++) await new Promise((r) => setTimeout(r, 5));
    assert.ok(held, "the kept record written, its fsync held");
    assert.equal(await s2.intake.pairOf(x), null, "the fsync pending: null");
  } finally { release(); }
  assert.deepEqual(await recovering, [], "not reconciled: the record isn't durable");
  assert.equal(s2.stream.health().state, "fail_closed");
  assert.equal(await s2.intake.pairOf(x), null, "the stream failed closed: null");
  assert.match(s2.intake.health().pairs[x], /failed closed|isn't durable/);
});

test("hold 3: the poller stopped and started again while the REAL intake's read is in flight: after that cycle settles, a fresh read, then periodic polling", async () => {
  const sets = [];
  const timers = { set: (ms, fn) => { sets.push({ ms, fn }); return sets.length; }, clear: () => {} };
  const w = world();
  w.add(1, [A()]);
  let gate = null, total = 0;
  const read = w.read;
  w.read = async (k) => { total += 1; if (gate) await gate; return read(k); };
  const s = await setup({ world: w, applied: 1, appliedHash: w.grants.get(1).hash });
  const p = new GrantPoller(s.intake, { timers });
  let release;
  gate = new Promise((r) => { release = r; });
  p.start();
  sets.shift().fn();
  await new Promise((r) => setImmediate(r));
  assert.equal(total, 1, "the first read in flight");
  p.stop();
  p.start();
  sets.shift().fn();
  gate = null; release();
  for (let i = 0; i < 20 && sets.length === 0; i++) await new Promise((r) => setImmediate(r));
  assert.equal(sets.length, 1);
  assert.equal(sets[0].ms, 0, "the new life's cycle right after");
  sets.shift().fn();
  for (let i = 0; i < 20 && sets.length === 0; i++) await new Promise((r) => setImmediate(r));
  assert.equal(total, 2, "a fresh read");
  assert.equal(sets.at(-1).ms, POLL_MS, "then the periodic timer");
  sets.shift().fn();
  for (let i = 0; i < 20 && sets.length === 0; i++) await new Promise((r) => setImmediate(r));
  assert.equal(total, 3, "and it polls");
  await p.stop();
});

test("hold 4: the service's own handler answering an empty 503, then a 404 no_grant, through the real reader: unavailable in transport health, then cleared since the service answered; a 429 stays rate with its 60 s retry", async () => {
  const hk = keyFromSeed(new Uint8Array(32).fill(11));
  let mode = "503";
  const ctx = {
    aud: "https://dev.sagebrush.space", get now() { return Date.now(); },
    host: async () => ({ fleet: FLEET, sign_key: hk.raw, revoked: false }), currentGen: async () => 1,
    bucket: async () => mode !== "429", nonces: { spend: async () => true },
    grant: { read: async () => { if (mode === "503") throw new Error("the store is down"); return null; } },
  };
  const fetch = async (url, init) => {
    const u = new URL(url);
    const r = await handleGrantRead({ method: "GET", target: u.pathname + u.search, scheme: "https", source: "198.51.100.7", header: init.headers["sagebrush-sig"], body: new Uint8Array(0) }, ctx);
    return new Response(r.body.length ? r.body : null, { status: r.status, headers: r.headers });
  };
  const read = grantReader({ aud: "https://dev.sagebrush.space", origin: "https://dev.sagebrush.space", host: HOST, signer: hk, gen: () => 1, fetch });
  const s = await setup({ world: { read } });
  const r1 = await s.intake.cycle();
  assert.deepEqual([r1.status, r1.cls], ["transport", "unavailable"]);
  assert.equal(s.intake.health().faults.transport?.reason, "unavailable");
  mode = "404";
  const r2 = await s.intake.cycle();
  assert.deepEqual([r2.status, r2.reason], ["refused", "no_grant"]);
  assert.equal(s.intake.health().faults.transport, undefined, "the service answered: cleared");
  assert.ok(s.intake.health().faults.no_grant);
  mode = "429";
  const r3 = await s.intake.cycle();
  assert.deepEqual([r3.status, r3.cls, r3.retryAfterMs], ["transport", "rate", 60_000]);
  assert.equal(s.intake.health().faults.transport?.reason, "rate");
});

test("hold 2, its sibling in the intake itself: while the generation's pair.store fsync is pending, pairOf is null; once it is durable, the pair", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  let hold = null, held = false;
  const streamIo = {
    open: (p, f, m) => fs.promises.open(p, f, m), write: (fh, buf) => fh.write(buf, 0, buf.length, null), close: (fh) => fh.close(),
    fsync: async (fh) => { if (hold) { const h = hold; hold = null; held = true; await h.gate; } return fh.datasync(); },
  };
  let release;
  const s = await setup({ world: w, streamIo, barrier: async (name) => { if (name === "after_dir_fsync") hold = { gate: new Promise((r) => { release = r; }) }; } });
  const cycling = s.intake.cycle();
  try {
    for (let i = 0; i < 200 && !held; i++) await new Promise((r) => setTimeout(r, 5));
    assert.ok(held, "the pair.store records written, their fsync held");
    assert.equal(await s.intake.pairOf(x), null, "not durable yet: null");
  } finally { release?.(); }
  assert.equal((await cycling).status, "applied");
  assert.ok(await s.intake.pairOf(x), "durable: the pair");
});

test("hold 4, its siblings: a gateway's empty 502 or 504 is unavailable too; a service refusal's fault clears once the host is current, and an answered refusal clears transport", async () => {
  for (const status of [502, 504]) {
    const read = grantReader({ aud: "https://dev.sagebrush.space", origin: "https://dev.sagebrush.space", host: HOST, signer: key, gen: () => 1,
      fetch: async () => new Response(null, { status }) });
    assert.deepEqual(await read(null), { refused: "unavailable", retryAfterMs: null }, String(status));
  }
  const w = world();
  w.add(1, [A()]);
  const s = await setup({ world: w });
  assert.equal((await s.intake.cycle()).status, "applied");
  w.fail.set("newest", { transport: "timeout" });
  await s.intake.cycle();
  w.fail.set("newest", { refused: "replay" });
  assert.equal((await s.intake.cycle()).status, "refused");
  assert.deepEqual([Boolean(s.intake.health().faults.service), s.intake.health().faults.transport], [true, undefined], "answered: transport cleared");
  w.fail.delete("newest");
  assert.equal((await s.intake.cycle()).status, "current");
  assert.deepEqual(s.intake.health().faults, {}, "current: the service refusal cleared");
});

// ---- the Codex hold at dfa82fa

test("hold 1 (dfa82fa): interrupted right after gen 1 is accepted, then a restart after the grant expired: recovery answers not_started, the grant stays applying, its open intent is closed unknown_effect (never reconciled_succeeded), and appliedGrantHash(1) is null", async () => {
  const x = A();
  const grant = env({ gen: 1, agents: [{ agent: x, tags: [], config: { x: 1 } }] });
  let expired = false;
  const verify = (bytes) => {
    if (expired) throw new FleetError("grant_expired", "expired");
    const b = JSON.parse(new TextDecoder().decode(bytes)).body; return { body: b, hash: hashOf(bytes), digest: hashOf(bytes) };
  };
  const bodyOf = (bytes) => JSON.parse(new TextDecoder().decode(bytes)).body;
  const s = await setup({ world: { read: async () => ({ refused: "no_grant" }) } });
  const stateDir = join(s.root, "state"), fenceDir = join(s.root, "fence");
  fs.mkdirSync(fenceDir);
  const executor = async (stream, barrier) => {
    const store = await HostStore.open(stateDir);
    const ad = auditAdapters(stream, { grantHashAt: (g) => store.grants.hashAt(g) });
    const fx = executorFx({ appendIntent: ad.appendIntent, audit: ad.audit, openIntents: ad.openIntents });
    return { store, sup: new Supervisor({ store, fx, verify, bodyOf, fenceDir, ...(barrier ? { barrier } : {}) }) };
  };
  const e1 = await executor(s.stream, async (n) => { if (n === "after_highwater_persist") throw new Error("crash"); });
  await assert.rejects(e1.sup.submit({ kind: "grant", bytes: grant }));
  assert.equal(e1.store.grants.pending().phase, "applying");
  e1.store.close();
  await s.stream.close();
  expired = true;
  const s2 = await setup({ root: s.root, world: { read: async () => ({ refused: "no_grant" }) } });
  const e2 = await executor(s2.stream);
  try {
    const r = await e2.sup.recover();
    assert.deepEqual([r.status, e2.store.grants.pending().phase], ["not_started", "applying"]);
    await s2.stream.drain();
    const phases = (await events(s2)).filter((b) => b.op === "grant.apply" && b.gen === 1).map((b) => b.phase);
    assert.ok(!phases.includes("reconciled_succeeded"), JSON.stringify(phases));
    assert.ok(phases.includes("unknown_effect"), JSON.stringify(phases));
    assert.equal(s2.stream.appliedGrantHash(1), null);
  } finally { e2.store.close(); }
});

test("hold 2 (dfa82fa): a durably recorded pair whose verification is in flight when an audit fsync fails with EIO: pairOf is null (the stream failed closed before the answer)", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  let fsyncFails = false, gate = null;
  const streamIo = {
    open: (p, f, m) => fs.promises.open(p, f, m), write: (fh, buf) => fh.write(buf, 0, buf.length, null), close: (fh) => fh.close(),
    fsync: async (fh) => { if (fsyncFails) throw Object.assign(new Error("EIO"), { code: "EIO" }); return fh.datasync(); },
  };
  const s = await setup({ world: w, streamIo, verifyHold: () => gate?.promise });
  assert.equal((await s.intake.cycle()).status, "applied");
  assert.ok(await s.intake.pairOf(x), "recorded durably: the pair");
  let release;
  gate = { promise: new Promise((r) => { release = r; }) };
  const asking = s.intake.pairOf(x);
  try {
    fsyncFails = true;
    s.adapters.audit({ kind: "grant.apply", gen: 1, phase: "succeeded" });
    await s.stream.drain();
    assert.equal(s.stream.health().state, "fail_closed");
  } finally { release(); }
  assert.equal(await asking, null);
  assert.equal(s.intake.health().pairs[x], "the audit stream failed closed");
});

test("hold 3 (dfa82fa): a cold catch-up to gen 2, stopped (or stopped and started) while the gen-1 read is pending: when the read returns the old cycle ends, no pair written, no record, no submit", async () => {
  for (const restart of [false, true]) {
    const w = world();
    const [x, y] = [A(), A()];
    w.add(1, [x], [x]); w.add(2, [x, y], [y]);
    let release, pending = false;
    const gate = new Promise((r) => { release = r; });
    const read = w.read;
    w.read = async (k) => { if (k === 1) { pending = true; await gate; } return read(k); };
    const s = await setup({ world: w });
    const cycling = s.intake.cycle();
    for (let i = 0; i < 50 && !pending; i++) await new Promise((r) => setImmediate(r));
    assert.ok(pending, "the gen-1 read pending");
    s.intake.stop();
    if (restart) s.intake.start();
    release();
    const r = await cycling;
    assert.equal(r.status, "stopped", `restart ${restart}`);
    assert.deepEqual([s.files.list(), s.ex.submits], [[], []], `restart ${restart}: nothing written or submitted`);
    assert.ok(!(await events(s)).some((b) => b.op === "grant.intake" || b.op === "pair.store"), `restart ${restart}: no record`);
  }
});

// ---- the Codex hold at 84802ce

test("hold 1 (84802ce): a catch-up to gen 3 stopped (or stopped and started) while gen 1's submit is pending: when it settles the old cycle ends stopped, reads [newest, 1], the hint not moved, no gen 2 read", async () => {
  for (const restart of [false, true]) {
    const w = world();
    for (let g = 1; g <= 3; g++) w.add(g, [A()]);
    let release, pending = false;
    const gate = new Promise((r) => { release = r; });
    const s = await setup({ world: w, submitHold: async () => { pending = true; await gate; } });
    const cycling = s.intake.cycle();
    for (let i = 0; i < 200 && !pending; i++) await new Promise((r) => setTimeout(r, 5));
    assert.ok(pending, "gen 1's submit pending");
    s.intake.stop();
    if (restart) s.intake.start();
    release();
    const r = await cycling;
    assert.equal(r.status, "stopped", `restart ${restart}`);
    assert.deepEqual(w.reads, [null, 1], `restart ${restart}: no gen 2 read`);
    assert.equal(s.hint.read().gen, 0, `restart ${restart}: the hint not moved`);
  }
});

test("hold 2 (84802ce): gen 1 interrupted after acceptance, expired and superseded by gen 2 (applied), then a restart with a gen-1 pair and no pair.store record: recovery reconciles gen 1 as unknown_effect with no hash, appliedGrantHash(1) is null, the pair isn't kept and pairOf is null", async () => {
  const x = A();
  const entry = { agent: x, tags: [], config: { x: 1 } };
  const g1 = env({ gen: 1, agents: [entry] }), g2 = env({ gen: 2, agents: [entry] });
  let expired1 = false;
  const verify = (bytes) => {
    const b = JSON.parse(new TextDecoder().decode(bytes)).body;
    if (expired1 && b.gen === 1) throw new FleetError("grant_expired", "expired");
    return { body: b, hash: hashOf(bytes), digest: hashOf(bytes) };
  };
  const bodyOf = (bytes) => JSON.parse(new TextDecoder().decode(bytes)).body;
  const none = { read: async () => ({ refused: "no_grant" }) };
  const s = await setup({ world: none });
  const stateDir = join(s.root, "state"), fenceDir = join(s.root, "fence");
  fs.mkdirSync(fenceDir);
  const executor = async (stream, barrier) => {
    const store = await HostStore.open(stateDir);
    const ad = auditAdapters(stream, { grantHashAt: (g) => store.grants.hashAt(g) });
    const fx = executorFx({ appendIntent: ad.appendIntent, audit: ad.audit, openIntents: ad.openIntents });
    return { store, sup: new Supervisor({ store, fx, verify, bodyOf, fenceDir, ...(barrier ? { barrier } : {}) }) };
  };
  // gen 1: accepted, then the crash
  const e1 = await executor(s.stream, async (n) => { if (n === "after_highwater_persist") throw new Error("crash"); });
  await assert.rejects(e1.sup.submit({ kind: "grant", bytes: g1 }));
  e1.store.close(); await s.stream.close();
  // gen 1 expired; gen 2 supersedes it and applies
  expired1 = true;
  const s2 = await setup({ root: s.root, world: none });
  const e2 = await executor(s2.stream);
  assert.equal((await e2.sup.submit({ kind: "grant", bytes: g2 })).status, "applied");
  e2.store.close(); await s2.stream.close();
  // the restart: recovery, then the intake's pair recovery with a gen-1 pair on disk and no record
  const s3 = await setup({ root: s.root, world: none });
  const e3 = await executor(s3.stream);
  try {
    await e3.sup.recover();
    await s3.stream.drain();
    const phases = (await events(s3)).filter((b) => b.op === "grant.apply" && b.gen === 1).map((b) => b.phase);
    assert.ok(!phases.includes("reconciled_succeeded"), JSON.stringify(phases));
    assert.equal(s3.stream.appliedGrantHash(1), null);
    const pair = { transfer: env({ agent: x, gen: 1, grant: hashOf(g1), to_host: HOST, to_host_key: FP, nonce: newId() }), receipt: env({ agent: x, gen: 1 }) };
    s3.files.ensure(); s3.files.stage(x, PairFiles.textOf(pair)); s3.files.syncDir();
    const store = e3.store;
    const intake = new GrantIntake({
      read: none.read, host: { id: HOST, fingerprint: FP }, verify,
      verifyPair: async (p) => ({ transfer: bodyOf(p.transfer), receipt: bodyOf(p.receipt), transferHash: hashOf(p.transfer) }),
      applied: () => { const h = store.grants.highwater; return { gen: h.gen, hash: store.grants.hashAt(h.gen), applying: store.grants.pending().phase === "applying" }; },
      listedSince: (a) => store.grants.record(a)?.listed_since ?? null, superseded: (g) => store.grants.superseded(g),
      submit: async () => ({ status: "refused" }), stream: s3.stream, files: s3.files, hint: s3.hint,
    });
    assert.equal(store.grants.record(x).listed_since, 1, "listed since gen 1");
    assert.deepEqual(await intake.recover(), [], "not kept");
    assert.equal(await intake.pairOf(x), null);
    assert.equal(store.grants.superseded?.(1), true, "gen 1's superseded marker");
    assert.equal(store.grants.superseded(2), false);
  } finally { e3.store.close(); }
});

test("hold 2 (84802ce), its sibling on the intake's own path: a pair stored and recorded for gen 1, whose grant the executor then marks superseded before it applied: pairOf is null, health says why", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const superseded = new Set();
  const s = await setup({ world: w, superseded: (g) => superseded.has(g) });
  await s.intake.cycle();
  assert.ok(await s.intake.pairOf(x));
  superseded.add(1);
  assert.equal(await s.intake.pairOf(x), null);
  assert.equal(s.intake.health().pairs[x], "gen 1 was superseded before it applied");
});

// ---- the Codex hold at 0b7c359

test("hold 3 (0b7c359): gen 1 interrupted after its pair.store and before its intake terminal; a restart while the service is unavailable (the intent reported), then another restart and a good retry: its kept record and its terminal both name the ORIGINAL intent in reconciles", async () => {
  const w = world();
  const x = A();
  w.add(1, [x], [x]);
  const s = await setup({ world: w, barrier: async (name) => { if (name === "after_pair_store") throw new Error("crash"); } });
  assert.equal((await s.intake.cycle()).status, "fault");
  const original = (await events(s)).find((b) => b.op === "grant.intake" && b.phase === "authorized");
  await s.stream.close();
  // (each restart as the daemon's: the executor's recovery closes the recovered intents, and the intake is told of
  //  the grant.intake ones, then its own recovery runs)
  const restart = async (world) => {
    const r = await setup({ root: s.root, world });
    const reported = [];
    const ad = auditAdapters(r.stream, { onRecovered: (i) => { if (i.op === "grant.intake" && i.gen) { reported.push(i.gen); r.intake.noteUnresolved(i.gen, { epoch: i.epoch, seq: i.seq }); } } });
    await ad.openIntents();
    await r.intake.recover();
    return { r, reported };
  };
  const first = await restart({ read: async () => ({ refused: "unavailable" }) });
  assert.deepEqual(first.reported, [1], "the first restart reports the intent");
  assert.equal((await first.r.intake.cycle()).status, "transport");
  await first.r.stream.close();
  const second = await restart(w);
  assert.equal((await second.r.intake.cycle()).status, "applied");
  const ref = { epoch: original.epoch, seq: original.seq };
  const ev = await events(second.r);
  const kept = ev.filter((b) => b.op === "pair.store" && b.detail.pair.action === "kept");
  const done = ev.filter((b) => b.op === "grant.intake" && b.phase === "succeeded");
  assert.deepEqual(kept.map((b) => b.detail.reconciles), [ref], "the kept record names the original intent");
  assert.deepEqual(done.map((b) => b.detail?.reconciles), [ref], "the terminal names it too");
  // and once resolved, a further restart reports it no more
  await second.r.stream.close();
  const third = await setup({ root: s.root, world: w });
  assert.equal(third.stream.unresolvedIntakes().has(1), false);
});
