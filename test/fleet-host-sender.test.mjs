// outbox.mjs and sender.mjs: the durable outbox and the loop that carries it to peer hosts, against a stand-in hub and
// sessions (the frames the sender writes are read back; receipts are answered by the row) and stand-in timers, so every
// wait is one the row fires. The real two-host path is in fleet-host-peer-send.test.mjs.
import assert from "node:assert/strict";
import { test } from "./host-linux-only.mjs";
import fs, { existsSync, readdirSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join, sep } from "node:path";
import { FleetError, enc, newId, unb64, MESSAGE_LIFE_MS, MESSAGE_TEXT_MAX } from "../lib/fleet/index.mjs";
import { frameReader } from "../lib/fleet/host/peer-messages.mjs";
import { PeerUnreachable } from "../lib/fleet/host/listener.mjs";
import { DONE_KEEP, Outbox, PENDING_PER_AGENT } from "../lib/fleet/host/outbox.mjs";
import { BACKOFF_MAX_MS, BACKOFF_MIN_MS, RECEIPT_MS, RESEND_MS, sender } from "../lib/fleet/host/sender.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const SELF = { host: newId(), aud: "https://dev.sagebrush.space", fleet: newId() };
const dirFor = () => tmpDir("sb-outbox-");
const flush = () => new Promise((r) => setImmediate(r));
const settle = async () => { for (let i = 0; i < 20; i++) await flush(); };

/** Stand-in timers: set() records, fire() runs the earliest (or one with that delay). */
function fakeTimers() {
  const pending = new Set();
  return {
    set(fn, ms) { const t = { fn, ms }; pending.add(t); return t; },
    clear(t) { pending.delete(t); },
    delays: () => [...pending].map((t) => t.ms).sort((a, b) => a - b),
    async fire(ms = null) {
      const t = [...pending].filter((x) => ms === null || x.ms === ms).sort((a, b) => a.ms - b.ms)[0];
      assert.ok(t, `a timer${ms === null ? "" : ` of ${ms} ms`} is set`);
      pending.delete(t);
      t.fn();
      await settle();
    },
    size: () => pending.size,
  };
}

/** A stand-in peer session: identity cipher; the msg frames written to it, read back. */
function fakeSession(host) {
  const closers = new Set();
  const reader = frameReader();
  const s = {
    kind: "peer", hash: newId(), peer: { body: { host } }, closed: false, frames: [],
    cipher: { send: { encrypt: (_ad, p) => p } },
    sink: { write: (ct) => { const f = reader.push(ct); if (f) s.frames.push(f); return true; } },
    onClose(fn) { if (s.closed) { queueMicrotask(fn); return () => {}; } closers.add(fn); return () => closers.delete(fn); },
    close() { if (!s.closed) { s.closed = true; for (const fn of closers) fn(); } },
  };
  return s;
}

/** The sender over an outbox with a stand-in hub; sign() encodes the body (the real signature is the core's rows). */
function rig({ resolve = async () => null, dial = null, grant = { gen: 2, digest: "D".repeat(43) }, sign = null, fsx = undefined, ownGrant = null } = {}) {
  const dir = dirFor();
  let t = 1_000_000;
  const now = () => t;
  const outbox = new Outbox(dir, { self: SELF.host, now, ...(fsx ? { fsx } : {}) });
  const sessions = new Map();
  const grantsSent = [];
  const hub = {
    peers: { get: (h) => { const s = sessions.get(h); return s && !s.closed ? s : null; } },
    dial, peerMessages: { sendGrant: (s) => grantsSent.push(s.hash) },
  };
  const timers = fakeTimers();
  const events = [];
  const chain = { seq: 4, hashes: ["h0", "h1", "h2", "h3", "h4"] };
  const snd = sender({ self: SELF, outbox, resolve, hub, sign: sign ?? (async (body) => enc(JSON.stringify(body))), chain: () => chain,
    ownGrant: ownGrant ?? (() => grant), now, timers, log: (e) => events.push(e) });
  const body = (f) => JSON.parse(new TextDecoder().decode(unb64(f.env)));
  const answer = async (s, f, status, extra = {}) => { snd.onReceipt(s, { v: 1, op: "receipt", id: f.id, status, ...extra }); await settle(); };
  return { dir, outbox, sessions, hub, timers, events, snd, body, answer, grantsSent, advance: (ms) => { t += ms; }, now };
}
/**
 * fill(), a synchronous run of thousands of messages whose own durability no row asks about, without its fsyncs: with
 * them this file made about 103,000, and a disk that takes 10 ms for each held it for 17 minutes. What a row is about
 * stays outside fill, with the real fsync. An fsx that wraps fsyncSync calls fs.fsyncSync as it is then (realFs).
 */
function unsynced(fill) {
  const real = fs.fsyncSync;
  fs.fsyncSync = () => {};
  syncBuiltinESMExports();
  try { return fill(); } finally { fs.fsyncSync = real; syncBuiltinESMExports(); }
}
const realFs = { ...fs, fsyncSync: (fd) => fs.fsyncSync(fd) };
const put = (r, to_host, extra = {}) => r.outbox.enqueue({ from_agent: newId(), to_host, to_agent: newId(), text: "the lattice run finished", ...extra });

test("the sender carries a host's messages one at a time, oldest first, each signed for the session it travels on; delivered finishes it", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m1 = put(r, H); r.advance(1); const m2 = put(r, H);
  r.snd.kick(H); await settle();
  assert.equal(s.frames.length, 1, "one in flight");
  const b = r.body(s.frames[0]);
  assert.equal(s.frames[0].id, m1.id);
  assert.deepEqual({ ...b, text: undefined }, { fleet: SELF.fleet, aud: SELF.aud, from_host: SELF.host, from_agent: m1.from_agent, to_host: H, to_agent: m1.to_agent,
    id: m1.id, at_ms: m1.at_ms, not_after_ms: m1.not_after_ms, channel: s.hash, chain_seq: 4, head_hash: "h4", grant_gen: 2, grant_digest: "D".repeat(43), text: undefined });
  assert.equal(b.text, m1.text);
  await r.answer(s, s.frames[0], "delivered");
  assert.deepEqual(r.outbox.outcome(m1.id).status, "delivered");
  assert.equal(s.frames.length, 2);
  assert.equal(s.frames[1].id, m2.id);
  await r.answer(s, s.frames[1], "delivered");
  assert.equal(r.outbox.pending().length, 0);
  assert.equal(r.timers.size(), 0, "nothing left to wake for");
});

test("refused is final, with the receiver's reason, and the next message goes; a receipt for another id or another session is ignored", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m1 = put(r, H); r.advance(1); const m2 = put(r, H);
  r.snd.kick(H); await settle();
  r.snd.onReceipt(s, { v: 1, op: "receipt", id: m2.id, status: "delivered" });
  r.snd.onReceipt(fakeSession(H), { v: 1, op: "receipt", id: m1.id, status: "delivered" });
  await settle();
  assert.equal(r.outbox.outcome(m1.id).status, "pending", "neither counts");
  await r.answer(s, s.frames[0], "refused", { reason: "not_granted" });
  assert.deepEqual({ ...r.outbox.outcome(m1.id), at_ms: 0 }, { status: "refused", reason: "not_granted", at_ms: 0 });
  assert.equal(s.frames.at(-1).id, m2.id);
});

test("retry: rate waits its retry_after_ms; grant_first sends this host's grant, then resends after RESEND_MS under the same id; chain_first resends after RESEND_MS", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m = put(r, H);
  r.snd.kick(H); await settle();
  await r.answer(s, s.frames[0], "retry", { reason: "rate", retry_after_ms: 60_000 });
  assert.deepEqual(r.timers.delays(), [60_000]);
  r.advance(60_000);
  await r.timers.fire(60_000);
  assert.equal(s.frames.length, 2);
  await r.answer(s, s.frames[1], "retry", { reason: "grant_first" });
  assert.deepEqual(r.grantsSent, [s.hash], "the grant sent first");
  assert.deepEqual(r.timers.delays(), [RESEND_MS]);
  await r.timers.fire();
  await r.answer(s, s.frames[2], "retry", { reason: "chain_first" });
  assert.deepEqual(r.timers.delays(), [RESEND_MS]);
  await r.timers.fire();
  assert.deepEqual(s.frames.map((f) => f.id), [m.id, m.id, m.id, m.id], "every resend under the same id");
  await r.answer(s, s.frames[3], "delivered");
  assert.equal(r.outbox.outcome(m.id).status, "delivered");
});

test("no receipt in time, or the session closing first: the backoff, doubling to its cap, back to the minimum at a receipt; never a wait past the message's end", async () => {
  const r = rig();
  const H = newId();
  let s = fakeSession(H);
  r.sessions.set(H, s);
  const m = put(r, H);
  r.snd.kick(H); await settle();
  assert.deepEqual(r.timers.delays(), [RECEIPT_MS], "the receipt's own time");
  await r.timers.fire(RECEIPT_MS);
  assert.deepEqual(r.timers.delays(), [BACKOFF_MIN_MS]);
  await r.timers.fire();
  s.close(); await settle();
  assert.deepEqual(r.timers.delays(), [2 * BACKOFF_MIN_MS], "closed: doubled");
  s = fakeSession(H); r.sessions.set(H, s);
  await r.timers.fire();
  await r.answer(s, s.frames[0], "retry", { reason: "outcome_unknown" });
  assert.deepEqual(r.timers.delays(), [BACKOFF_MIN_MS], "a receipt: back to the minimum");
  // (the cap, and the message's own end)
  const r2 = rig();
  const H2 = newId();
  const m2 = put(r2, H2, { life_ms: MESSAGE_LIFE_MS });
  r2.snd.kick(H2); await settle();
  for (let i = 0; i < 40; i++) { const d = r2.timers.delays()[0]; assert.ok(d <= BACKOFF_MAX_MS); r2.advance(d); await r2.timers.fire(); if (r2.outbox.outcome(m2.id).status !== "pending") break; }
  assert.equal(r2.outbox.outcome(m2.id).status, "expired", "expired at its end, not a backoff later");
  assert.ok(r2.now() <= m2.not_after_ms + 1);
  void m;
});

test("an expired message is finished expired, never sent; with no grant of its own this host sends nothing", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m = put(r, H, { life_ms: 1000 });
  r.advance(1000);
  r.snd.kick(H); await settle();
  assert.equal(s.frames.length, 0);
  assert.equal(r.outbox.outcome(m.id).status, "expired");
  const r2 = rig({ grant: null });
  const s2 = fakeSession(H); r2.sessions.set(H, s2);
  put(r2, H);
  r2.snd.kick(H); await settle();
  assert.equal(s2.frames.length, 0, "no grant: nothing sent");
  assert.deepEqual(r2.timers.delays(), [BACKOFF_MIN_MS]);
});

test("the dial: resolve's urls in order, past an unreachable one; a refusal (the certificate, the chain) tries no other url; unknown or a corrupt source: the backoff", async () => {
  const H = newId();
  const tried = [];
  let s = null;
  const r = rig({
    resolve: async (h) => (h === H ? { certBytes: new Uint8Array([1]), urls: ["ws://10.0.0.1:7780", "ws://10.0.0.2:7780"] } : null),
    dial: async (target) => {
      tried.push(target.url);
      if (target.url === "ws://10.0.0.1:7780") throw new PeerUnreachable("no socket");
      s = fakeSession(H); r.sessions.set(H, s); return s;
    },
  });
  put(r, H);
  r.snd.kick(H); await settle();
  assert.deepEqual(tried, ["ws://10.0.0.1:7780", "ws://10.0.0.2:7780"]);
  assert.equal(s.frames.length, 1, "sent on the session the second url gave");
  // (a refusal at the first url: the second is never tried)
  const tried2 = [];
  const r2 = rig({ resolve: async () => ({ certBytes: new Uint8Array([1]), urls: ["ws://10.0.0.1:7780", "ws://10.0.0.2:7780"] }),
    dial: async (t) => { tried2.push(t.url); throw new FleetError("host_revoked", "revoked"); } });
  put(r2, H);
  r2.snd.kick(H); await settle();
  assert.deepEqual(tried2, ["ws://10.0.0.1:7780"]);
  assert.deepEqual(r2.timers.delays(), [BACKOFF_MIN_MS]);
  assert.ok(r2.events.some((e) => e.dial_failed === H && e.code === "host_revoked"));
  // (unknown host, and a corrupt source)
  for (const resolve of [async () => null, async () => { throw new FleetError("bad_form", "peers.json: not JSON"); }]) {
    let dialed = false;
    const r3 = rig({ resolve, dial: async () => { dialed = true; return null; } });
    put(r3, H);
    r3.snd.kick(H); await settle();
    assert.equal(dialed, false);
    assert.deepEqual(r3.timers.delays(), [BACKOFF_MIN_MS]);
  }
});

test("stop: an exchange under way settles, a host waiting on its backoff has no wake-up left, and nothing more is sent", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m = put(r, H);
  put(r, newId()); // (a host that can't be reached: waiting on its backoff when stop comes)
  r.snd.kick(); await settle();
  assert.ok(r.timers.delays().includes(BACKOFF_MIN_MS), "one host waits on its backoff");
  r.snd.stop(); await settle();
  await r.snd.idle();
  assert.equal(r.timers.size(), 0);
  assert.equal(r.outbox.outcome(m.id).status, "pending", "kept for the next start");
  r.snd.kick(H); await settle();
  assert.equal(s.frames.length, 1, "nothing more sent");
});

test("the outbox: durable across a reopen; an outcome recorded before a crash removed the pending file is honoured; its bounds and refusals", async () => {
  const dir = dirFor();
  const ob = new Outbox(dir, { self: SELF.host });
  const H = newId(), a = newId();
  const m1 = ob.enqueue({ from_agent: a, to_host: H, to_agent: newId(), text: "one" });
  const m2 = ob.enqueue({ from_agent: a, to_host: H, to_agent: newId(), text: "two" });
  const re = new Outbox(dir, { self: SELF.host });
  assert.deepEqual(re.pending(H).map((m) => m.id).sort(), [m1.id, m2.id].sort(), "both survive a reopen");
  // (a crash after the outcome was written, before the pending file went)
  writeFileSync(join(dir, "outbox", "done", `${m1.id}.json`), JSON.stringify({ id: m1.id, to_host: H, to_agent: m1.to_agent, status: "delivered", reason: null, at_ms: 5 }), { mode: 0o600 });
  const re2 = new Outbox(dir, { self: SELF.host });
  assert.deepEqual(re2.pending().map((m) => m.id), [m2.id], "never sent again once its outcome is recorded");
  assert.equal(existsSync(join(dir, "outbox", "pending", `${m1.id}.json`)), false);
  assert.equal(re2.outcome(m1.id).status, "delivered");
  assert.equal(re2.finish(m1.id, "delivered"), false, "not pending: left alone");
  assert.equal(re2.finish(m2.id, "refused", "not_granted"), true);
  assert.equal(existsSync(join(dir, "outbox", "pending", `${m2.id}.json`)), false, "the pending file goes at once");
  const m3 = re2.enqueue({ from_agent: a, to_host: H, to_agent: newId(), text: "three" });
  assert.equal(re2.outcome(newId()), null);
  // (an outcome read for its sender: its own message only; another agent's, or an outcome naming no sender, is unknown)
  assert.deepEqual(re2.outcome(m2.id, a)?.status, "refused");
  assert.equal(re2.outcome(m2.id, newId()), null, "another agent's outcome");
  assert.equal(re2.outcome(m3.id, a)?.status, "pending");
  assert.equal(re2.outcome(m3.id, newId()), null, "another agent's pending message");
  assert.equal(re2.outcome(m1.id, a), null, "an outcome that names no sender");
  // (a recipient on this host is queued like any other: the sender delivers it locally)
  const local = re2.enqueue({ from_agent: a, to_host: SELF.host, to_agent: newId(), text: "here" });
  assert.deepEqual(re2.hosts().includes(SELF.host), true);
  assert.equal(re2.finish(local.id, "delivered"), true);
  // (refusals)
  const no = (x, code, why) => assert.throws(() => re2.enqueue({ from_agent: a, to_host: H, to_agent: newId(), text: "x", ...x }), (e) => e.code === code, why);
  no({ to_host: "nope" }, "bad_form", "a host id");
  no({ text: "é".repeat(MESSAGE_TEXT_MAX / 2 + 1) }, "limit", "over 32 KiB");
  no({ life_ms: MESSAGE_LIFE_MS + 1 }, "bad_form", "over an hour");
  no({ life_ms: 0 }, "bad_form", "no life");
  no({ text: 5 }, "bad_form", "text not a string");
  assert.throws(() => re2.finish(m3.id, "lost"), (e) => e.code === "bad_form");
  assert.throws(() => re2.finish(m3.id, "refused", "Not A Code"), (e) => e.code === "bad_form");
  // (an agent's share)
  const b = newId();
  unsynced(() => { for (let i = 0; i < PENDING_PER_AGENT; i++) re2.enqueue({ from_agent: b, to_host: H, to_agent: newId(), text: `${i}` }); });
  assert.throws(() => re2.enqueue({ from_agent: b, to_host: H, to_agent: newId(), text: "over" }), (e) => e.code === "limit");
  // (only the newest DONE_KEEP outcomes survive a reopen; a temporary in done is removed)
  writeFileSync(join(dir, "outbox", "done", ".x.json.1.tmp"), "half", { mode: 0o600 });
  for (let i = 0; i < DONE_KEEP + 3; i++) {
    const id = newId();
    writeFileSync(join(dir, "outbox", "done", `${id}.json`), JSON.stringify({ id, to_host: H, to_agent: a, status: "delivered", reason: null, at_ms: 10 + i }), { mode: 0o600 });
  }
  new Outbox(dir, { self: SELF.host });
  assert.equal(readdirSync(join(dir, "outbox", "done")).length, DONE_KEEP);
});

/** A promise the row releases. */
const held = () => { let release; const p = new Promise((r) => { release = r; }); return { p, release }; };

test("a stop while the message is being signed, or while its peer is being dialed: nothing is sent once the wait ends", async () => {
  const gate = held();
  const r = rig({ sign: async (body) => { await gate.p; return enc(JSON.stringify(body)); } });
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m = put(r, H);
  r.snd.kick(H); await settle();
  r.snd.stop();
  gate.release(); await settle();
  assert.equal(s.frames.length, 0, "stopped while signing: no frame");
  assert.equal(r.outbox.outcome(m.id).status, "pending", "kept for the next start");
  const dialGate = held();
  let s2 = null;
  const r2 = rig({ resolve: async () => ({ certBytes: new Uint8Array([1]), urls: ["ws://10.0.0.1:7780"] }),
    dial: async () => { await dialGate.p; s2 = fakeSession(H); r2.sessions.set(H, s2); return s2; } });
  put(r2, H);
  r2.snd.kick(H); await settle();
  r2.snd.stop();
  dialGate.release(); await settle();
  assert.equal(s2.frames.length, 0, "stopped while dialing: no frame");
});

test("a message whose end passes while it is being signed, or while its peer is dialed, is finished expired and never sent", async () => {
  const gate = held();
  const r = rig({ sign: async (body) => { await gate.p; return enc(JSON.stringify(body)); } });
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m = put(r, H, { life_ms: 1000 });
  r.snd.kick(H); await settle();
  r.advance(1000);
  gate.release(); await settle();
  assert.equal(s.frames.length, 0, "past its end while signing: no frame");
  assert.equal(r.outbox.outcome(m.id).status, "expired");
  const dialGate = held();
  let s2 = null;
  const r2 = rig({ resolve: async () => ({ certBytes: new Uint8Array([1]), urls: ["ws://10.0.0.1:7780"] }),
    dial: async () => { await dialGate.p; s2 = fakeSession(H); r2.sessions.set(H, s2); return s2; } });
  const m2 = put(r2, H, { life_ms: 1000 });
  r2.snd.kick(H); await settle();
  r2.advance(1000);
  dialGate.release(); await settle();
  assert.equal(s2.frames.length, 0, "past its end while dialing: no frame");
  assert.equal(r2.outbox.outcome(m2.id).status, "expired");
});

test("the outbox keeps any text it accepted across a reopen, even control characters (six bytes each in JSON) up to the inbox's bound; text the receiver's inbox must refuse is refused at enqueue; the outcomes stay bounded without a reopen", async () => {
  const dir = dirFor();
  const ob = new Outbox(dir, { self: SELF.host });
  const H = newId(), a = newId();
  // (the most control characters a stored inbox record holds: 10,000 at six bytes each)
  const text = "\u0001".repeat(10_000);
  const m = ob.enqueue({ from_agent: a, to_host: H, to_agent: newId(), text });
  // (the receiver's inbox rules, checked here before anything is sent: empty text, and a record over the bound)
  assert.throws(() => ob.enqueue({ from_agent: a, to_host: H, to_agent: newId(), text: "" }), (e) => e.code === "bad_form", "empty text");
  assert.throws(() => ob.enqueue({ from_agent: a, to_host: H, to_agent: newId(), text: "\u0001".repeat(MESSAGE_TEXT_MAX) }), (e) => e.code === "limit", "32 KiB of control characters");
  const re = new Outbox(dir, { self: SELF.host });
  assert.deepEqual(re.pending().map((x) => x.id), [m.id], "still pending after a reopen");
  assert.equal(re.pending()[0].text, text, "its text whole");
  // (DONE_KEEP + 3 outcomes recorded in one run: the newest DONE_KEEP are kept as they go)
  let t = 0;
  const ob2 = new Outbox(dirFor(), { self: SELF.host, now: () => ++t });
  const ids = [];
  unsynced(() => {
    for (let i = 0; i < DONE_KEEP + 3; i++) {
      const x = ob2.enqueue({ from_agent: newId(), to_host: H, to_agent: newId(), text: "x" });
      ob2.finish(x.id, "delivered");
      ids.push(x.id);
    }
  });
  assert.equal(readdirSync(ob2.doneDir).length, DONE_KEEP);
  assert.equal(ob2.outcome(ids[0]), null, "the oldest went");
  assert.equal(ob2.outcome(ids.at(-1)).status, "delivered", "the newest kept");
});

test("a lookup naming another host's certificate: the dial authenticates THAT host, its session is never used for this one, no frame is sent, and its receipt can't finish the message", async () => {
  const A = newId(), B = newId();
  let sB = null;
  const r = rig({
    resolve: async (h) => (h === A ? { certBytes: new Uint8Array([2]), urls: ["ws://10.0.0.1:7780", "ws://10.0.0.2:7780"] } : null),
    // (the dial verifies the certificate it was given, B's, and answers a session with B)
    dial: async () => { sB = fakeSession(B); r.sessions.set(B, sB); return sB; },
  });
  const m = put(r, A);
  r.snd.kick(A); await settle();
  assert.equal(sB.frames.length, 0, "nothing sent on B's session");
  assert.ok(r.events.some((e) => e.dial_failed === A && e.code === "peer_mismatch"));
  r.snd.onReceipt(sB, { v: 1, op: "receipt", id: m.id, status: "delivered" }); await settle();
  assert.equal(r.outbox.outcome(m.id).status, "pending", "B's receipt finishes nothing");
  assert.deepEqual(r.timers.delays(), [BACKOFF_MIN_MS]);
  // (and a session held under A's name that is somehow another host's: refused before the frame too)
  const r2 = rig();
  const wrong = fakeSession(B);
  r2.sessions.set(A, wrong);
  const m2 = put(r2, A);
  r2.snd.kick(A); await settle();
  assert.equal(wrong.frames.length, 0, "no frame on a session that isn't A's");
  assert.equal(r2.outbox.outcome(m2.id).status, "pending");
});

test("an outcome durably recorded stays recorded when the cleanup after it fails: the message isn't pending, and it isn't sent again", async () => {
  let failNext = false;
  // (the real filesystem, but the next directory fsync fails once when armed: the pending directory's, after the outcome)
  const fsx = { ...fs, fsyncSync: (fd) => { if (failNext) { failNext = false; throw Object.assign(new Error("EIO"), { code: "EIO" }); } return fs.fsyncSync(fd); } };
  const r = rig({ fsx });
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m = put(r, H);
  r.snd.kick(H); await settle();
  failNext = true;
  await r.answer(s, s.frames[0], "delivered");
  assert.equal(failNext, false, "the cleanup's fsync failed");
  assert.equal(r.outbox.outcome(m.id).status, "delivered");
  assert.deepEqual(r.outbox.pending(), []);
  r.snd.kick(H); await settle();
  assert.equal(s.frames.length, 1, "sent once");
  assert.deepEqual(new Outbox(r.dir, { self: SELF.host }).pending(), [], "and not after a reopen either");
});

test("a receiver's rate is its sender's: that agent's messages to the host wait as asked (no early resend, never past their own ends), while another agent's message to the same host goes at once", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const A = newId(), B = newId();
  const a1 = put(r, H, { from_agent: A });
  r.snd.kick(H); await settle();
  await r.answer(s, s.frames[0], "retry", { reason: "rate", retry_after_ms: 60_000 });
  assert.deepEqual(r.timers.delays(), [60_000]);
  // (A's next message waits with it: nothing of A's sent early)
  r.advance(1);
  const a2 = put(r, H, { from_agent: A });
  r.snd.kick(H); await settle();
  assert.equal(s.frames.length, 1, "nothing of A's sent early");
  // (B's message to the same host goes at once, and is delivered, while A waits)
  r.advance(1);
  const b = put(r, H, { from_agent: B });
  r.snd.kick(H); await settle();
  assert.deepEqual(s.frames.map((f) => f.id), [a1.id, b.id], "B's goes, not behind A's wait");
  await r.answer(s, s.frames[1], "delivered");
  assert.equal(r.outbox.outcome(b.id).status, "delivered");
  assert.equal(r.outbox.outcome(a1.id).status, "pending");
  assert.ok(r.timers.delays().every((d) => d <= 60_000), "A's wait stays as asked");
  // (the wait over: A's messages go again, oldest first)
  r.advance(60_000);
  await r.timers.fire();
  assert.equal(s.frames.at(-1).id, a1.id);
  await r.answer(s, s.frames.at(-1), "delivered");
  assert.equal(s.frames.at(-1).id, a2.id);
});

test("a very long queue of waiting messages (128,000, within the outbox's broadcast-expanded bound) schedules its next wake, never overflowing the stack", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const A = newId();
  const m = put(r, H, { from_agent: A });
  r.snd.kick(H); await settle();
  await r.answer(s, s.frames[0], "retry", { reason: "rate", retry_after_ms: 60_000 });
  // (128,000 more of A's messages to H, all waiting with it)
  const real = r.outbox.pending.bind(r.outbox), many = Array.from({ length: 128_000 }, (_, i) => ({ ...m, id: `${m.id}-${i}`, at_ms: m.at_ms + 1 + i }));
  r.outbox.pending = (h = null) => (h === H ? [...real(h), ...many] : real(h));
  r.snd.kick(H); await settle();
  assert.deepEqual(r.timers.delays(), [60_000], "woken when the first may go");
  assert.equal(s.frames.length, 1, "nothing sent early");
});

test("a sender's rate wait never passes its message's own end: a message that ends sooner expires at its time, not after the wait", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const A = newId();
  put(r, H, { from_agent: A });
  r.advance(1);
  const short = put(r, H, { from_agent: A, life_ms: 10_000 });
  r.snd.kick(H); await settle();
  await r.answer(s, s.frames[0], "retry", { reason: "rate", retry_after_ms: 60_000 });
  assert.ok(Math.min(...r.timers.delays()) <= 10_000, `woken by the short one's end: ${r.timers.delays()}`);
  r.advance(10_000);
  await r.timers.fire(Math.min(...r.timers.delays()));
  assert.equal(r.outbox.outcome(short.id).status, "expired", "expired at its end, not after the wait");
  assert.equal(s.frames.length, 1, "nothing resent early");
});

test("a stop after a grant_first receipt, before the worker resumes: no grant is sent", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  put(r, H);
  r.snd.kick(H); await settle();
  r.snd.onReceipt(s, { v: 1, op: "receipt", id: s.frames[0].id, status: "retry", reason: "grant_first" });
  r.snd.stop();
  await settle();
  assert.deepEqual(r.grantsSent, []);
});

test("this host's grant read after the dial: a dial whose re-read brought a newer generation sends under that one; a stale_generation refusal while the grant has moved on is sent again, not final", async () => {
  const H = newId();
  let gen = 1, s = null;
  const r = rig({
    ownGrant: () => ({ gen, digest: "D".repeat(43) }),
    resolve: async () => ({ certBytes: new Uint8Array([1]), urls: ["ws://10.0.0.1:7780"] }),
    dial: async () => { gen = 2; s = fakeSession(H); r.sessions.set(H, s); return s; }, // (the dial's own re-read: generation 2)
  });
  const m = put(r, H);
  r.snd.kick(H); await settle();
  assert.equal(r.body(s.frames[0]).grant_gen, 2, "signed under the generation the dial brought");
  // (and a refusal for a stale generation, the grant having moved on again since: sent again under the new one)
  gen = 3;
  await r.answer(s, s.frames[0], "refused", { reason: "stale_generation" });
  assert.equal(r.outbox.outcome(m.id).status, "pending", "not final");
  await r.timers.fire();
  assert.equal(r.body(s.frames[1]).grant_gen, 3);
  // (the same refusal with the grant unchanged is the answer: final)
  await r.answer(s, s.frames[1], "refused", { reason: "stale_generation" });
  assert.deepEqual({ ...r.outbox.outcome(m.id), at_ms: 0 }, { status: "refused", reason: "stale_generation", at_ms: 0 });
});

test("an expired message whose outcome can't be recorded yet is tried again after the backoff, never sent", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m = put(r, H, { life_ms: 1000 });
  r.advance(1000);
  // (the outcomes' directory unavailable for a while: moved away, then back)
  fs.renameSync(r.outbox.doneDir, `${r.outbox.doneDir}.away`);
  r.snd.kick(H); await settle();
  assert.equal(s.frames.length, 0);
  assert.equal(r.outbox.pending().some((x) => x.id === m.id), true, "still pending");
  assert.deepEqual(r.timers.delays(), [BACKOFF_MIN_MS], "tried again later");
  fs.renameSync(`${r.outbox.doneDir}.away`, r.outbox.doneDir);
  await r.timers.fire();
  assert.equal(r.outbox.outcome(m.id).status, "expired");
  assert.equal(s.frames.length, 0, "never sent");
});

test("the outbox on reload: a pending file it can't read (an I/O error) is kept for a later load; an answered message's leftover pending file is never brought back by pruning", async () => {
  const dir = dirFor();
  const ob = new Outbox(dir, { self: SELF.host });
  const H = newId();
  const m = ob.enqueue({ from_agent: newId(), to_host: H, to_agent: newId(), text: "kept" });
  let eio = true;
  const fsx = { ...fs, readFileSync: (p, ...a) => { if (eio && String(p).endsWith(`${m.id}.json`)) throw Object.assign(new Error("EIO"), { code: "EIO" }); return fs.readFileSync(p, ...a); } };
  new Outbox(dir, { self: SELF.host, fsx });
  assert.equal(existsSync(join(dir, "outbox", "pending", `${m.id}.json`)), true, "the unreadable file is kept");
  eio = false;
  assert.deepEqual(new Outbox(dir, { self: SELF.host }).pending().map((x) => x.id), [m.id], "and a healthy load has it");
  // (an answered message whose pending file couldn't be removed, then DONE_KEEP more outcomes, then a reload)
  let t = 0, stuck = null;
  const fsx2 = { ...realFs, unlinkSync: (p) => { if (stuck && String(p).endsWith(`pending${sep}${stuck}.json`)) throw Object.assign(new Error("EIO"), { code: "EIO" }); return fs.unlinkSync(p); } };
  const dir2 = dirFor();
  const ob2 = new Outbox(dir2, { self: SELF.host, now: () => ++t, fsx: fsx2 });
  const a = ob2.enqueue({ from_agent: newId(), to_host: H, to_agent: newId(), text: "answered" });
  stuck = a.id;
  ob2.finish(a.id, "delivered");
  assert.equal(existsSync(join(dir2, "outbox", "pending", `${a.id}.json`)), true, "its pending file is left over");
  unsynced(() => { for (let i = 0; i < DONE_KEEP; i++) { const x = ob2.enqueue({ from_agent: newId(), to_host: H, to_agent: newId(), text: "x" }); ob2.finish(x.id, "delivered"); } });
  assert.equal(ob2.outcome(a.id).status, "delivered", "its outcome isn't pruned while the leftover is there");
  const re = new Outbox(dir2, { self: SELF.host, fsx: fsx2 });
  assert.equal(re.pending().some((x) => x.id === a.id), false, "never pending again");
  stuck = null;
  const re2 = new Outbox(dir2, { self: SELF.host });
  assert.equal(re2.pending().some((x) => x.id === a.id), false);
  assert.equal(existsSync(join(dir2, "outbox", "pending", `${a.id}.json`)), false, "the leftover is removed once it can be");
});

test("the outbox when an outcome can't be read or a leftover's presence can't be told: the answered message is never made sendable, and its outcome isn't pruned", async () => {
  const H = newId();
  // (an answered message whose pending file was left behind, then a load where only its outcome can't be read)
  const dir = dirFor();
  let t = 0, stuck = null;
  const unlinkFails = { ...realFs, unlinkSync: (p) => { if (stuck && String(p).endsWith(`pending${sep}${stuck}.json`)) throw Object.assign(new Error("EIO"), { code: "EIO" }); return fs.unlinkSync(p); } };
  const ob = new Outbox(dir, { self: SELF.host, now: () => ++t, fsx: unlinkFails });
  const a = ob.enqueue({ from_agent: newId(), to_host: H, to_agent: newId(), text: "answered" });
  stuck = a.id;
  ob.finish(a.id, "delivered");
  const outcomeUnreadable = { ...fs, readFileSync: (p, ...x) => { if (String(p).endsWith(`done${sep}${a.id}.json`)) throw Object.assign(new Error("EIO"), { code: "EIO" }); return fs.readFileSync(p, ...x); } };
  const re = new Outbox(dir, { self: SELF.host, fsx: outcomeUnreadable });
  assert.equal(re.pending().some((x) => x.id === a.id), false, "not sendable while its outcome can't be read");
  // (pruning when the leftover's presence can't be told: its outcome is kept)
  const lstatFails = { ...unlinkFails, lstatSync: (p, ...x) => { if (String(p).endsWith(`pending${sep}${a.id}.json`)) throw Object.assign(new Error("EIO"), { code: "EIO" }); return fs.lstatSync(p, ...x); } };
  const ob2 = new Outbox(dir, { self: SELF.host, now: () => ++t, fsx: lstatFails });
  unsynced(() => { for (let i = 0; i < DONE_KEEP; i++) { const x = ob2.enqueue({ from_agent: newId(), to_host: H, to_agent: newId(), text: "x" }); ob2.finish(x.id, "delivered"); } });
  assert.equal(existsSync(join(dir, "outbox", "done", `${a.id}.json`)), true, "the protecting outcome is kept");
  stuck = null;
  assert.equal(new Outbox(dir, { self: SELF.host }).pending().some((x) => x.id === a.id), false, "and a healthy load never revives it");
});

test("a failed removal while pruning is tried again at the next completion: the outcomes come back to the bound", async () => {
  const dir = dirFor(), H = newId();
  let t = 0, failOnce = false;
  const fsx = { ...realFs, unlinkSync: (p) => { if (failOnce && String(p).includes(`${sep}done${sep}`)) { failOnce = false; throw Object.assign(new Error("EIO"), { code: "EIO" }); } return fs.unlinkSync(p); } };
  const ob = new Outbox(dir, { self: SELF.host, now: () => ++t, fsx });
  const done = () => { const x = ob.enqueue({ from_agent: newId(), to_host: H, to_agent: newId(), text: "x" }); ob.finish(x.id, "delivered"); };
  unsynced(() => { for (let i = 0; i < DONE_KEEP; i++) done(); });
  failOnce = true;
  done();
  assert.equal(readdirSync(ob.doneDir).length, DONE_KEEP + 1, "the failed removal left one over");
  const oldest = readdirSync(ob.doneDir).map((n) => JSON.parse(fs.readFileSync(join(ob.doneDir, n), "utf8"))).sort((x, y) => x.at_ms - y.at_ms)[0].id;
  done(); done();
  assert.equal(readdirSync(ob.doneDir).length, DONE_KEEP, "tried again: back to the bound");
  assert.equal(ob.outcome(oldest), null, "the oldest is the one removed");
});

test("a final answer that can't be recorded yet is kept: recorded once the store is back, never sent again, and the message's end doesn't replace it", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m = put(r, H, { life_ms: 5000 });
  r.snd.kick(H); await settle();
  fs.renameSync(r.outbox.doneDir, `${r.outbox.doneDir}.away`); // (the outcomes' directory unavailable)
  await r.answer(s, s.frames[0], "refused", { reason: "not_granted" });
  assert.equal(r.outbox.pending().some((x) => x.id === m.id), true, "not recorded yet");
  r.advance(5000); // (and the message's end passes meanwhile)
  fs.renameSync(`${r.outbox.doneDir}.away`, r.outbox.doneDir);
  await r.timers.fire();
  assert.equal(s.frames.length, 1, "never sent again");
  assert.deepEqual({ ...r.outbox.outcome(m.id), at_ms: 0 }, { status: "refused", reason: "not_granted", at_ms: 0 }, "the answer, not expired");
});

test("the wait for a receipt ends at the message's own end: it expires on time, and the next message for that host goes", async () => {
  const r = rig();
  const H = newId(), s = fakeSession(H);
  r.sessions.set(H, s);
  const m1 = put(r, H, { life_ms: 1000 });
  r.advance(1);
  const m2 = put(r, H);
  r.snd.kick(H); await settle();
  assert.deepEqual(r.timers.delays(), [999], "the receipt's wait is the message's remaining life, not RECEIPT_MS");
  r.advance(999);
  await r.timers.fire(); // (no receipt by its end)
  await r.timers.fire(); // (the wake at its end)
  assert.equal(r.outbox.outcome(m1.id).status, "expired");
  assert.equal(s.frames.at(-1).id, m2.id, "the next message went");
});

test("pruning never removes an outcome before its leftover pending file's removal is durable", async () => {
  const H = newId(), dir = dirFor();
  let t = 0, stuck = null, leftover = null, failNextSync = false;
  const fsx = { ...fs,
    unlinkSync: (p) => {
      if (stuck && String(p).endsWith(`pending${sep}${stuck}.json`)) throw Object.assign(new Error("EIO"), { code: "EIO" });
      if (leftover && String(p).endsWith(`pending${sep}${leftover}.json`)) failNextSync = true; // (the sync right after the leftover's removal fails)
      return fs.unlinkSync(p);
    },
    fsyncSync: (fd) => { if (failNextSync) { failNextSync = false; throw Object.assign(new Error("EIO"), { code: "EIO" }); } return fs.fsyncSync(fd); } };
  const ob = new Outbox(dir, { self: SELF.host, now: () => ++t, fsx });
  const a = ob.enqueue({ from_agent: newId(), to_host: H, to_agent: newId(), text: "answered" });
  stuck = a.id;
  ob.finish(a.id, "delivered");
  stuck = null; // (the leftover can be removed now, but the sync after its removal fails: the removal isn't durable)
  leftover = a.id;
  unsynced(() => { for (let i = 0; i < DONE_KEEP; i++) { const x = ob.enqueue({ from_agent: newId(), to_host: H, to_agent: newId(), text: "x" }); ob.finish(x.id, "delivered"); } });
  assert.equal(existsSync(join(dir, "outbox", "done", `${a.id}.json`)), true, "the outcome is kept while the removal isn't durable");
});
