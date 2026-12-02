// The browser channel's handshake, host side (lib/fleet/channel/accept.mjs; design agent-autonomous-browser-channel.md
// r4 §3): the pre-Noise checks, the record's checks, fresh vs resume (H1), and one durable compare-and-set per agent
// before message 2 (H2), on a real chain, host certificate and signed record, and a real DurableState under the
// host's lock. Linux only, as the host store is.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { FleetError, b64, newId, keyFromSeed, seal, sealAdd, applyChainEntry as apply, hostFingerprint, verifyHostCert, sha256b64 } from "../lib/fleet/index.mjs";
import { lockDir, realIo } from "../lib/fleet/host/store.mjs";
import { acceptMessage1, openChannelStore, prologueBytes, STORE_NAME } from "../lib/fleet/channel/accept.mjs";
import { HOST_SCOPE_KEY, STREAMS_SLOT_SUFFIX, allowsStreams, openBrowserSession } from "../lib/fleet/core/verify.mjs";
import { appRecord } from "../lib/fleet/core/relay.mjs";
import { message2Outcome } from "../lib/fleet/channel/message2.mjs";
import { initiator, x25519Generate } from "../lib/fleet/channel/noise.mjs";

const AUD = "https://dev.sagebrush.space";
const NOW = 1_800_000_000_000;
const code = async (fn) => { try { await fn(); } catch (e) { if (e instanceof FleetError) return e.code; throw e; } return "ok"; };
let n = 90;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++));

/** A fleet (native device N), a host with its certificate and X25519 key, an agent, and the host's channel store. */
async function setup(t) {
  const fleet = newId(), host = newId(), agent = newId(), ctx = { aud: AUD, fleet };
  const N = key(), nId = newId(), rec = key();
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const chain = (await apply(null, seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N), ctx)).state;
  const H = key(), encKey = x25519Generate();
  const fp = await hostFingerprint(host, H.raw, encKey.raw);
  const cert = await verifyHostCert(seal("sb.host-cert.v1", sN, { fleet, aud: AUD, chain_seq: 0, host, sign_key: b64(H.raw), enc_key: b64(encKey.raw), fingerprint: b64(fp), name: "box", at_ms: 1 }, N), { ...ctx, chain });
  const dir = mkdtempSync(join(tmpdir(), "fleet-channel-"));
  const lock = await lockDir(dir);
  t.after(async () => { await lock.release(); rmSync(dir, { recursive: true, force: true }); });
  const store = openChannelStore(dir, lock);
  let gen = 1;
  const s = {
    fleet, host, agent, chain, cert, encKey, store, dir, lock, N, sN,
    // a session as the app makes it: its X25519 key, and the record the person's device signs
    session(extra = {}) {
      const app = x25519Generate();
      // (a field given as undefined is left out: a host-scope record names no agent)
      const body = Object.fromEntries(Object.entries({ fleet, aud: AUD, at_ms: NOW - 1000, not_before_ms: NOW - 1000, not_after_ms: NOW + 3_600_000, session: newId(), host, agent,
        browser_gen: gen++, host_gen: 3, chain_seq: 0, app_session_pub: b64(app.raw), account_origins_manifest_sha256: b64(new Uint8Array(32).fill(1)),
        exceptions_sha256: b64(new Uint8Array(32).fill(2)), ...extra }).filter(([, v]) => v !== undefined));
      return { app, body, record: seal("sb.browser-session.v1", sN, body, N) };
    },
    prologue: (sess, resume_n = 0, extra = {}) => ({ fleet, aud: AUD, session: sess.body.session, host, agent, browser_gen: sess.body.browser_gen, host_gen: sess.body.host_gen, resume_n, ...extra }),
    // message 1 from the app, for prologue p (the app's own view of it)
    message1: (sess, p, appKey = sess.app) => initiator({ s: appKey, rs: encKey.raw, prologue: prologueBytes(p) }),
    ctx: (p, extra = {}) => ({ self: { host, aud: AUD, fleet }, prologue: p, encKey, cert, chain, store, now: NOW, live: () => {}, ...extra }),
  };
  return s;
}

async function handshake(s, sess, resume_n = 0, extra = {}) {
  const p = s.prologue(sess, resume_n);
  const I = s.message1(sess, p);
  const a = await acceptMessage1(I.writeMessage1(sess.record), s.ctx(p, extra));
  const r2 = a.reply();
  const i2 = I.readMessage2(r2.message);
  return { a, r2, i2 };
}

test("a fresh session: accepted, committed before message 2, message 2 carries the committed values, and the transport works", async (t) => {
  const s = await setup(t);
  const sess = s.session({ browser_gen: 5 });
  const { a, r2, i2 } = await handshake(s, sess);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(i2.payload)), { browser_gen: 5, host_gen: 3, resume_n: 0 });
  assert.deepEqual(a.accepted, { host_gen: 3, browser_gen: 5, resume_n: 0 });
  const live = s.store.get().agents[s.agent];
  assert.deepEqual([live.high, live.live.session, live.live.resume_n, live.live.app_static], [5, sess.body.session, 0, sess.body.app_session_pub]);
  assert.equal(live.live.record_sha256, await sha256b64(sess.record));
  assert.deepEqual(r2.receive.decrypt(new Uint8Array(0), i2.send.encrypt(new Uint8Array(0), Uint8Array.of(7))), Uint8Array.of(7));
  assert.equal(await code(() => a.reply()), "bad_form", "message 2 is written once");
});

test("fresh vs resume (r4.1): a fresh session needs a strictly higher browser_gen; an id may recur only above it; a resume needs the exact live session", async (t) => {
  const s = await setup(t);
  const one = s.session({ browser_gen: 5 });
  await handshake(s, one);
  // fresh: an equal or lower browser_gen is refused, whatever the session id
  assert.equal(await code(() => handshake(s, s.session({ browser_gen: 5 }))), "browser_gen_stale", "equal");
  assert.equal(await code(() => handshake(s, s.session({ browser_gen: 4 }))), "browser_gen_stale", "lower");
  assert.equal(await code(() => handshake(s, s.session({ browser_gen: 5, session: one.body.session }))), "browser_gen_stale", "the live session's id at its own gen");
  assert.equal(await code(() => handshake(s, s.session({ browser_gen: 3, session: one.body.session }))), "browser_gen_stale", "an old id at an old gen");
  // resume: exactly resume_n + 1, the same record and key; the exact live record at another counter gets A2's
  // authenticated refusal naming the stored value, and nothing is written
  assert.deepEqual((await handshake(s, one, 2)).a.refused, { host_gen: 3, browser_gen: 5, resume_n: 0 }, "a skipped resume_n");
  assert.equal((await handshake(s, one, 1)).a.accepted.resume_n, 1);
  assert.deepEqual((await handshake(s, one, 1)).a.refused, { host_gen: 3, browser_gen: 5, resume_n: 1 }, "the same resume_n again");
  const otherKey = s.session({ browser_gen: 5, session: one.body.session });
  assert.equal(await code(() => handshake(s, otherKey, 2)), "bad_form", "the live session, re-signed with another app key");
  // a new session replaces the old one: the old one never resumes again
  const two = s.session({ browser_gen: 6 });
  await handshake(s, two);
  assert.equal(await code(() => handshake(s, one, 2)), "browser_gen_stale", "a replaced session resuming");
  assert.equal(await code(() => handshake(s, s.session({ browser_gen: 7 }), 1)), "browser_gen_stale", "a resume of a session never accepted");
  assert.equal(await code(() => handshake(s, s.session({ browser_gen: 6 }), 1)), "browser_gen_stale", "a resume of another session at the live session's browser_gen");
  // the same id again, at a higher browser_gen: a new tuple, accepted (identity is (host, agent, browser_gen, session))
  assert.equal((await handshake(s, s.session({ browser_gen: 7, session: one.body.session }))).a.accepted.browser_gen, 7, "an id reused above the high-water mark");
  assert.deepEqual(Object.keys(s.store.get().agents[s.agent]).sort(), ["high", "live"], "no history of retired ids");
});

test("r4.1: far past any history size, an id never returns at an old or equal browser_gen", async (t) => {
  const s = await setup(t);
  const first = s.session({ browser_gen: 1 });
  await handshake(s, first);
  for (let g = 2; g <= 260; g++) await handshake(s, s.session({ browser_gen: g }));
  assert.equal(s.store.get().agents[s.agent].high, 260);
  assert.equal(await code(() => handshake(s, s.session({ browser_gen: 1, session: first.body.session }))), "browser_gen_stale", "its own old gen");
  assert.equal(await code(() => handshake(s, s.session({ browser_gen: 259, session: first.body.session }))), "browser_gen_stale", "a gen below the mark");
  assert.equal(await code(() => handshake(s, s.session({ browser_gen: 260, session: first.body.session }))), "browser_gen_stale", "the mark itself");
});

test("before Noise: a stream for another host, fleet or audience, and a held key that isn't the certified one, are refused", async (t) => {
  const s = await setup(t);
  const sess = s.session();
  const garbage = new Uint8Array(200); // (never read: the refusal comes first)
  const p = s.prologue(sess);
  assert.equal(await code(() => acceptMessage1(garbage, s.ctx({ ...p, host: newId() }))), "not_granted");
  assert.equal(await code(() => acceptMessage1(garbage, s.ctx({ ...p, fleet: newId() }))), "not_granted");
  assert.equal(await code(() => acceptMessage1(garbage, s.ctx({ ...p, aud: "https://sagebrush.space" }))), "bad_audience");
  assert.equal(await code(() => acceptMessage1(garbage, s.ctx(p, { encKey: x25519Generate() }))), "not_granted", "the held key, checked here and not left to Noise");
  assert.equal(await code(() => acceptMessage1(garbage, s.ctx(p))), "bad_signature", "the positive control: garbage reaches Noise (an all-zero e)");
});

test("the record: its fields are the stream's, its key is the initiator's, its time window holds", async (t) => {
  const s = await setup(t);
  const run = async (sess, p = s.prologue(sess), extra = {}, appKey) => acceptMessage1(s.message1(sess, p, appKey).writeMessage1(sess.record), s.ctx(p, extra));
  const ok = s.session();
  assert.equal(await code(() => run(ok)), "ok");
  for (const [k, v] of [["session", newId()], ["agent", newId()], ["browser_gen", 2], ["host_gen", 4]]) {
    const sess = s.session();
    assert.equal(await code(() => run(sess, { ...s.prologue(sess), [k]: v })), "bad_form", k);
  }
  const sess = s.session();
  assert.equal(await code(() => run(sess, s.prologue(sess), {}, x25519Generate())), "bad_signature", "an initiator key that isn't app_session_pub");
  assert.equal(await code(() => run(s.session({ not_after_ms: NOW - 1000 + 12 * 3600_000 + 1 }))), "bad_form", "past 12 hours");
  assert.equal(await code(() => run(s.session({ not_before_ms: NOW + 1 }))), "grant_expired", "not yet");
  assert.equal(await code(() => run(s.session({ not_after_ms: NOW }))), "grant_expired", "now = not_after_ms");
  assert.equal(await code(() => run(s.session({ not_after_ms: NOW + 1 }))), "ok", "the last millisecond");
  assert.equal(Object.keys(s.store.get().agents).length, 1, "only the accepted ones committed");
});

test("the live checks: a refusal before the commit, and one only at commit time, both commit nothing", async (t) => {
  const s = await setup(t);
  const sess = s.session({ browser_gen: 3 });
  const p = s.prologue(sess);
  const revoked = () => { const e = new FleetError("host_revoked"); throw e; };
  assert.equal(await code(() => acceptMessage1(s.message1(sess, p).writeMessage1(sess.record), s.ctx(p, { live: revoked }))), "host_revoked");
  let calls = 0;
  const lateRevoke = () => { if (++calls === 2) throw new FleetError("agent_revoked"); };
  assert.equal(await code(() => acceptMessage1(s.message1(sess, p).writeMessage1(sess.record), s.ctx(p, { live: lateRevoke }))), "agent_revoked");
  assert.equal(calls, 2, "checked again inside the commit");
  assert.deepEqual(s.store.get().agents, {}, "nothing committed");
  assert.equal((await handshake(s, sess)).a.accepted.browser_gen, 3, "and the same session is then accepted");
});

test("(a) durable before message 2: a failed commit gives no message 2; a lost reply (or a failed relay authorization) never rolls back", async (t) => {
  const s = await setup(t);
  // a store whose write fails at the fsync: the commit refuses, there is no reply to send, and the store is in doubt
  const dir = mkdtempSync(join(tmpdir(), "fleet-channel-io-"));
  const lock = await lockDir(dir);
  t.after(async () => { await lock.release(); rmSync(dir, { recursive: true, force: true }); });
  let failing = false;
  const io = { ...realIo, fsync: (fd) => { if (failing) throw Object.assign(new Error("fsync failed"), { code: "EIO" }); return realIo.fsync(fd); } };
  const broken = openChannelStore(dir, lock, io);
  failing = true;
  const sess = s.session({ browser_gen: 2 });
  const p = s.prologue(sess);
  await assert.rejects(acceptMessage1(s.message1(sess, p).writeMessage1(sess.record), s.ctx(p, { store: broken })), (e) => e.code === "EIO");
  assert.equal(await code(() => broken.get()), "outcome_unknown", "in doubt until reloaded");
  failing = false;
  assert.deepEqual(broken.reload().agents, {}, "and nothing was committed");
  // the lost reply: accepted and committed, message 2 never sent (or the relay's authorization failed after the commit)
  const lost = s.session({ browser_gen: 4 });
  const lp = s.prologue(lost);
  await acceptMessage1(s.message1(lost, lp).writeMessage1(lost.record), s.ctx(lp)); // (reply() never called)
  assert.equal(s.store.get().agents[s.agent].live.session, lost.body.session, "committed");
  assert.deepEqual((await handshake(s, lost, 0)).a.refused, { host_gen: 3, browser_gen: 4, resume_n: 0 }, "the same fresh attempt again: never rolled back, and told so (A2)");
  assert.equal((await handshake(s, lost, 1)).a.accepted.resume_n, 1, "then the next resume_n");
});

test("(b) two responders sharing one store: concurrent fresh sessions at one browser_gen, and concurrent resumes, have exactly one winner", async (t) => {
  const s = await setup(t);
  const a = s.session({ browser_gen: 8 }), b = s.session({ browser_gen: 8 });
  const both = await Promise.allSettled([handshake(s, a), handshake(s, b)]);
  assert.deepEqual(both.map((r) => r.status).sort(), ["fulfilled", "rejected"]);
  assert.equal(both.find((r) => r.status === "rejected").reason.code, "browser_gen_stale");
  const winner = both[0].status === "fulfilled" ? a : b;
  assert.equal(s.store.get().agents[s.agent].live.session, winner.body.session);
  const resumes = await Promise.all([handshake(s, winner, 1), handshake(s, winner, 1)]);
  assert.deepEqual(resumes.map((r) => (r.a.accepted ? "accepted" : "refused")).sort(), ["accepted", "refused"], "one winner; the loser is told the stored value (A2)");
  assert.equal(resumes.find((r) => r.a.refused).a.refused.resume_n, 1);
  assert.equal(s.store.get().agents[s.agent].live.resume_n, 1);
  // a second store on the same directory can't open while the first holds the lock
  await assert.rejects(lockDir(s.dir), (e) => e.code === "in_progress");
});

test("the store refuses a file that isn't its closed shape", async (t) => {
  const s = await setup(t);
  await handshake(s, s.session({ browser_gen: 2 }));
  for (const bad of [{ v: 2, agents: {} }, { v: 1, agents: { x: { high: 0, live: null } } }, { v: 1, agents: {}, extra: 1 }]) {
    assert.throws(() => s.store.commit((st) => { Object.assign(st, bad); if (bad.extra === undefined) delete st.extra; if (bad.v === 2) st.v = 2; if (bad.agents.x) st.agents = bad.agents; }), (e) => e.code === "bad_form", JSON.stringify(bad));
  }
  assert.equal(s.store.get().agents[s.agent].high, 2, "unchanged");
});

// ---- addendum A2: the one authenticated answer to a refusal, and the app's reading of message 2

const storeText = (s) => readFileSync(join(s.dir, STORE_NAME), "utf8");
const attemptOf = (sess, resume_n) => ({ host_gen: sess.body.host_gen, browser_gen: sess.body.browser_gen, resume_n });
/** One attempt through the real acceptMessage1 and compare-and-set; `lose` drops message 2 (reply never sent). */
async function attempt(s, sess, resume_n, { lose = false } = {}) {
  const p = s.prologue(sess, resume_n);
  const I = s.message1(sess, p);
  const a = await acceptMessage1(I.writeMessage1(sess.record), s.ctx(p));
  if (lose) return { a };
  const r2 = a.reply();
  const i2 = I.readMessage2(r2.message);
  return { a, r2, outcome: message2Outcome(i2.payload, attemptOf(sess, resume_n)) };
}

test("A2: a fresh session whose message 2 was lost: the retry at 0 is told 0, with no effect, and resume 1 then succeeds", async (t) => {
  const s = await setup(t);
  const sess = s.session({ browser_gen: 4 });
  await attempt(s, sess, 0, { lose: true }); // (committed; message 2 never reaches the app)
  const before = storeText(s);
  const retry = await attempt(s, sess, 0);
  assert.deepEqual(retry.a.refused, { host_gen: 3, browser_gen: 4, resume_n: 0 });
  assert.equal(retry.a.accepted, undefined, "nothing admitted");
  assert.deepEqual(Object.keys(retry.r2), ["message"], "a refusal hands out no transport");
  assert.deepEqual(retry.outcome, { refused: true, next: 1 }, "the app reads the authenticated refusal");
  assert.equal(storeText(s), before, "the store is byte-identical: nothing written");
  const next = await attempt(s, sess, 1);
  assert.deepEqual([next.a.accepted.resume_n, next.outcome.accepted], [1, true]);
});

test("A2: a resume whose message 2 was lost: the retry at n is told n, then n + 1 resumes; a lost refusal is answered the same again", async (t) => {
  const s = await setup(t);
  const sess = s.session({ browser_gen: 2 });
  await attempt(s, sess, 0);
  await attempt(s, sess, 1, { lose: true });
  const before = storeText(s);
  // (the refusal's own message 2 lost too: the same retry gets the same answer, still with no effect)
  const first = await attempt(s, sess, 1, { lose: true });
  assert.deepEqual(first.a.refused, { host_gen: 3, browser_gen: 2, resume_n: 1 });
  const again = await attempt(s, sess, 1);
  assert.deepEqual([again.a.refused.resume_n, again.outcome], [1, { refused: true, next: 2 }]);
  assert.equal(storeText(s), before);
  assert.equal((await attempt(s, sess, 2)).a.accepted.resume_n, 2);
});

test("A2: an attempt that never committed (its message 1 lost): the retry at the same n is simply accepted", async (t) => {
  const s = await setup(t);
  const sess = s.session({ browser_gen: 2 });
  await attempt(s, sess, 0);
  // (message 1 at 1 never reached the host: nothing happened there, so the retry at 1 is the next)
  const r = await attempt(s, sess, 1);
  assert.deepEqual([r.a.accepted.resume_n, r.outcome.accepted], [1, true]);
});

test("A2: silence stays silent: another key, record or session, and a replaced or stale one, get no message 2 at all", async (t) => {
  const s = await setup(t);
  const one = s.session({ browser_gen: 5 });
  await attempt(s, one, 0);
  const before = storeText(s);
  // (the live session re-signed with another app key; the same fields re-signed into another record; another session)
  assert.equal(await code(() => attempt(s, s.session({ browser_gen: 5, session: one.body.session }), 0)), "browser_gen_stale");
  assert.equal(await code(() => attempt(s, s.session({ browser_gen: 5, session: one.body.session }), 2)), "bad_form");
  // (the same session, generation and app key in another valid record, signed by the same device: its hash differs)
  const otherBody = { ...one.body, at_ms: one.body.at_ms + 1 };
  const resigned = { ...one, body: otherBody, record: seal("sb.browser-session.v1", s.sN, otherBody, s.N) };
  assert.equal(await code(() => attempt(s, resigned, 2)), "bad_form", "another record of the live session: silent");
  assert.equal(await code(() => attempt(s, resigned, 0)), "browser_gen_stale", "and fresh: silent");
  assert.equal(await code(() => attempt(s, s.session({ browser_gen: 6 }), 1)), "browser_gen_stale", "a session never accepted");
  assert.equal(storeText(s), before);
  await attempt(s, s.session({ browser_gen: 6 }), 0);
  assert.equal(await code(() => attempt(s, one, 1)), "browser_gen_stale", "a replaced session: silent, even with its exact old record");
  assert.equal(await code(() => attempt(s, one, 0)), "browser_gen_stale");
});

test("A2: a replayed old message 1 of the live session gets the refusal, writes nothing, and doesn't disturb the session", async (t) => {
  const s = await setup(t);
  const sess = s.session({ browser_gen: 3 });
  const p1 = s.prologue(sess, 0);
  const old = s.message1(sess, p1).writeMessage1(sess.record);
  await acceptMessage1(old, s.ctx(p1)).then((a) => a.reply());
  await attempt(s, sess, 1);
  const before = storeText(s);
  const replayed = await acceptMessage1(old, s.ctx(p1));
  assert.deepEqual(replayed.refused, { host_gen: 3, browser_gen: 3, resume_n: 1 });
  replayed.reply();
  assert.equal(storeText(s), before);
  assert.equal((await attempt(s, sess, 2)).a.accepted.resume_n, 2, "the live session goes on");
});

test("A2: the app's reading of message 2: two closed shapes, exactly this attempt's values, and nothing else", () => {
  const at = { host_gen: 3, browser_gen: 5, resume_n: 2 };
  const p = (v) => new TextEncoder().encode(JSON.stringify(v));
  const bad = (v, why) => assert.throws(() => message2Outcome(typeof v === "string" ? new TextEncoder().encode(v) : p(v), at), (e) => e instanceof FleetError && e.code === "bad_form", why);
  assert.deepEqual(message2Outcome(p({ browser_gen: 5, host_gen: 3, resume_n: 2 }), at), { accepted: true });
  assert.deepEqual(message2Outcome(p({ browser_gen: 5, host_gen: 3, refused: "resume_n", resume_n: 2 }), at), { refused: true, next: 3 });
  bad({ browser_gen: 5, host_gen: 3, resume_n: 1 }, "accepted at another counter");
  bad({ browser_gen: 5, host_gen: 4, resume_n: 2 }, "accepted at another host_gen");
  bad({ browser_gen: 5, host_gen: 3, refused: "resume_n", resume_n: 1 }, "a refusal naming n - 1");
  bad({ browser_gen: 5, host_gen: 3, refused: "resume_n", resume_n: 3 }, "a refusal naming n + 1");
  bad({ browser_gen: 6, host_gen: 3, refused: "resume_n", resume_n: 2 }, "another browser_gen");
  bad({ browser_gen: 5, host_gen: 2, refused: "resume_n", resume_n: 2 }, "another host_gen");
  bad({ browser_gen: 5, host_gen: 3, refused: "other", resume_n: 2 }, "another refused value");
  bad({ browser_gen: 5, host_gen: 3, refused: "resume_n", resume_n: 2, x: 1 }, "an extra key");
  bad({ browser_gen: 5, refused: "resume_n", resume_n: 2 }, "a missing key");
  bad('{"host_gen":3,"browser_gen":5,"resume_n":2}', "not canonical");
  const top = { host_gen: 3, browser_gen: 5, resume_n: Number.MAX_SAFE_INTEGER };
  assert.throws(() => message2Outcome(p({ browser_gen: 5, host_gen: 3, refused: "resume_n", resume_n: Number.MAX_SAFE_INTEGER }), top), (e) => e.code === "bad_form", "no next past the safe integers");
});

// ---- a record signed by a bound key, and the suite (device-binding-and-browser-channel-d1.md §2, §3 B1)

const DAY = 24 * 3600_000;
/** The fleet's chain plus a "bind" entry by its device of a fresh channel-sign key: { chain, bindingId, C }. */
async function bindOn(s, chain = s.chain, extra = {}) {
  const C = key(), bindingId = newId();
  const entry = seal("sb.device-chain.v1", s.sN, { fleet: s.fleet, aud: AUD, seq: chain.seq + 1, prev: chain.head, op: "bind", at_ms: NOW - DAY, auth_time_ms: NOW - DAY,
    binding: bindingId, device: s.sN.id, bound: [{ purpose: "channel-sign", alg: "ed25519", key: b64(C.raw) }], not_after_ms: NOW + 7 * DAY, request: b64(new Uint8Array(32).fill(n++)), ...extra }, s.N);
  return { chain: (await apply(chain, entry, { aud: AUD, fleet: s.fleet })).state, bindingId, C };
}
/** A session record signed by binding b's channel-sign key, with its suite (none for null). */
function boundSession(s, b, { suite = "aesgcm", ...extra } = {}) {
  const sess = s.session(suite === null ? extra : { suite, ...extra });
  return { ...sess, record: seal("sb.browser-session.v1", { kind: "bound", id: b.bindingId, alg: "ed25519", key: b.C.key }, sess.body, b.C) };
}
/** One attempt with both ends in `suite` (or the host in hostSuite), against `chain`. */
async function suiteAttempt(s, sess, { suite = "aesgcm", hostSuite = suite, chain = s.chain, resume_n = 0 } = {}) {
  const p = s.prologue(sess, resume_n);
  const I = initiator({ s: sess.app, rs: s.encKey.raw, prologue: prologueBytes(p), suite });
  const a = await acceptMessage1(I.writeMessage1(sess.record), s.ctx(p, { suite: hostSuite, chain }));
  const r2 = a.reply();
  return { a, r2, i2: I.readMessage2(r2.message) };
}

test("§2, §3: a record signed by a bound channel-sign key, over the aesgcm suite, is admitted end to end", async (t) => {
  const s = await setup(t);
  const b = await bindOn(s);
  const sess = boundSession(s, b, { browser_gen: 4 });
  const { a, r2, i2 } = await suiteAttempt(s, sess, { chain: b.chain });
  assert.deepEqual(a.accepted, { host_gen: 3, browser_gen: 4, resume_n: 0 });
  assert.deepEqual(JSON.parse(new TextDecoder().decode(i2.payload)), { browser_gen: 4, host_gen: 3, resume_n: 0 });
  const live = s.store.get().agents[s.agent].live;
  assert.deepEqual([live.session, live.app_static, live.record_sha256], [sess.body.session, sess.body.app_session_pub, await sha256b64(sess.record)]);
  assert.deepEqual(r2.receive.decrypt(new Uint8Array(0), i2.send.encrypt(new Uint8Array(0), Uint8Array.of(9))), Uint8Array.of(9), "the aesgcm transport");
  assert.equal((await suiteAttempt(s, sess, { chain: b.chain, resume_n: 1 })).a.accepted.resume_n, 1, "and its resume");
  // (a device-signed record naming aesgcm, over aesgcm)
  assert.equal((await suiteAttempt(s, s.session({ browser_gen: 5, suite: "aesgcm" }))).a.accepted.browser_gen, 5);
});

test("§3 B1: the record's suite is the one used; absent means chachapoly; a lie in the open fails message 1", async (t) => {
  const s = await setup(t);
  const b = await bindOn(s);
  const on = { chain: b.chain };
  assert.equal(await code(() => suiteAttempt(s, boundSession(s, b, { suite: "chachapoly" }), on)), "bad_form", "a record naming chachapoly, run over aesgcm");
  assert.equal(await code(() => suiteAttempt(s, boundSession(s, b), { ...on, suite: "chachapoly" })), "bad_form", "a record naming aesgcm, run over chachapoly");
  assert.equal(await code(() => suiteAttempt(s, boundSession(s, b, { suite: null }), on)), "bad_form", "no suite in the record, run over aesgcm");
  assert.equal(await code(() => suiteAttempt(s, s.session({ suite: "chachapoly" }))), "bad_form", "a device record naming chachapoly, run over aesgcm");
  assert.equal(await code(() => suiteAttempt(s, s.session())), "bad_form", "a device record naming no suite, run over aesgcm");
  assert.equal(await code(() => suiteAttempt(s, boundSession(s, b), { ...on, hostSuite: "chachapoly" })), "bad_signature", "the open names another suite than the initiator ran: message 1 fails");
  const p = s.prologue(s.session());
  assert.equal(await code(() => acceptMessage1(new Uint8Array(200), s.ctx(p, { suite: "aes" }))), "bad_form", "an unknown suite");
  assert.deepEqual(s.store.get().agents, {}, "nothing committed");
  assert.equal((await suiteAttempt(s, boundSession(s, b, { suite: null, browser_gen: 7 }), { ...on, suite: "chachapoly" })).a.accepted.browser_gen, 7, "a bound record with no suite, over chachapoly");
});

test("§2: a bound record against the pinned chain: an unbound binding, a removed root, an unknown or expired binding, another key, refused", async (t) => {
  const s = await setup(t);
  const b = await bindOn(s);
  const sess = boundSession(s, b);
  const at = (c, extra = {}) => seal("sb.device-chain.v1", s.sN, { fleet: s.fleet, aud: AUD, seq: c.seq + 1, prev: c.head, at_ms: NOW, auth_time_ms: NOW, ...extra }, s.N);
  const unbound = (await apply(b.chain, at(b.chain, { op: "unbind", binding: b.bindingId }), { aud: AUD, fleet: s.fleet })).state;
  assert.equal(await code(() => suiteAttempt(s, sess, { chain: unbound })), "device_removed", "a fresh handshake after the binding is unbound");
  assert.equal(await code(() => suiteAttempt(s, sess)), "device_unknown", "a chain without the binding (pinned before it)");
  const expired = await bindOn(s, s.chain, { at_ms: NOW - 10 * DAY, not_after_ms: NOW - DAY });
  assert.equal(await code(() => suiteAttempt(s, boundSession(s, expired, { at_ms: NOW - 2 * DAY, not_before_ms: NOW - 2 * DAY, not_after_ms: NOW - DAY }), { chain: expired.chain })), "grant_expired", "an expired binding");
  assert.equal(await code(() => suiteAttempt(s, boundSession(s, b, { not_after_ms: NOW + 7 * DAY + 1 }), { chain: b.chain })), "grant_expired", "a record outliving its binding (B7)");
  const other = await bindOn(s, b.chain);
  assert.equal(await code(() => suiteAttempt(s, boundSession(s, { ...b, C: other.C }), { chain: other.chain })), "bad_signature", "another binding's key under this binding's id");
  // (the root device removed: a second native device, bound, then removed by the first)
  const D = key(), dId = newId();
  const add = sealAdd({ kind: "device", id: s.sN.id, alg: "ed25519", key: s.N.key }, { fleet: s.fleet, aud: AUD, seq: b.chain.seq + 1, prev: b.chain.head, op: "add", at_ms: NOW, auth_time_ms: NOW,
    device: { id: dId, alg: "ed25519", key: b64(D.raw), name: "pc", tier: "native" } }, s.N, D);
  let c2 = (await apply(b.chain, add, { aud: AUD, fleet: s.fleet })).state;
  const sD = { kind: "device", id: dId, alg: "ed25519", key: D.key }, CD = key(), bD = newId();
  c2 = (await apply(c2, seal("sb.device-chain.v1", sD, { fleet: s.fleet, aud: AUD, seq: c2.seq + 1, prev: c2.head, op: "bind", at_ms: NOW - DAY, auth_time_ms: NOW - DAY, binding: bD, device: dId,
    bound: [{ purpose: "channel-sign", alg: "ed25519", key: b64(CD.raw) }], not_after_ms: NOW + 7 * DAY, request: b64(new Uint8Array(32).fill(n++)) }, D), { aud: AUD, fleet: s.fleet })).state;
  const dSess = boundSession(s, { bindingId: bD, C: CD });
  const removed = (await apply(c2, at(c2, { op: "remove", remove: dId, regrants: [] }), { aud: AUD, fleet: s.fleet })).state;
  assert.equal(await code(() => suiteAttempt(s, dSess, { chain: removed })), "device_removed", "the binding's root device removed");
  assert.deepEqual(s.store.get().agents, {}, "nothing committed");
  assert.equal((await suiteAttempt(s, dSess, { chain: c2 })).a.accepted.browser_gen, dSess.body.browser_gen, "the same record, before the removal");
});

test("§3 B1, review: the responder runs only the suite the relay-authenticated open names; a browser can't make the host run the other suite on its key's transcript", async (t) => {
  const s = await setup(t);
  const b = await bindOn(s);
  const before = readFileSync(join(s.dir, STORE_NAME), "utf8");
  // (each refusal throws from acceptMessage1: there is no result, so no reply() and no transport frames exist)
  const refused = async (sess, initSuite, openSuite, chain = b.chain) => {
    const p = s.prologue(sess);
    const m1 = initiator({ s: sess.app, rs: s.encKey.raw, prologue: prologueBytes(p), suite: initSuite }).writeMessage1(sess.record);
    let out = null;
    const c = await code(async () => { out = await acceptMessage1(m1, s.ctx(p, { suite: openSuite, chain })); });
    assert.equal(out, null, "no result, so no message 2 and no transport");
    return c;
  };
  assert.equal(await refused(boundSession(s, b, { suite: "chachapoly" }), "chachapoly", "aesgcm"), "bad_signature", "an aesgcm open, a chachapoly message 1");
  assert.equal(await refused(boundSession(s, b, { suite: "aesgcm" }), "aesgcm", "chachapoly"), "bad_signature", "a chachapoly open, an aesgcm message 1");
  assert.equal(await refused(s.session({ suite: "aesgcm" }), "aesgcm", "chachapoly", s.chain), "bad_signature", "the same for a device-signed record");
  assert.equal(await refused(boundSession(s, b, { suite: "chachapoly" }), "aesgcm", "aesgcm"), "bad_form", "an aesgcm open and message 1, a record naming chachapoly");
  assert.equal(await refused(boundSession(s, b, { suite: null }), "aesgcm", "aesgcm"), "bad_form", "an aesgcm open and message 1, a record naming no suite");
  assert.equal(await refused(s.session({ suite: "chachapoly" }), "aesgcm", "aesgcm", s.chain), "bad_form", "a device record naming chachapoly over aesgcm");
  assert.equal(await refused(s.session(), "aesgcm", "aesgcm", s.chain), "bad_form", "a device record naming no suite over aesgcm");
  assert.equal(readFileSync(join(s.dir, STORE_NAME), "utf8"), before, "nothing committed");
});

// ---- the session's mode and scope: drive or streams, one agent's or the host's (the person's own kernel, terminal and
// files, never an agent grant's). The verifier's own rows are the shared fixtures' browser_sessions.

const HOST = { scope: "host", mode: "streams", agent: undefined };
/** A handshake for a session whose stream names `key` as its agent (the record's agent, or "@host"). */
async function scoped(s, sess, key, resume_n = 0, extra = {}) {
  const p = s.prologue(sess, resume_n, { agent: key });
  const a = await acceptMessage1(s.message1(sess, p).writeMessage1(sess.record), s.ctx(p, extra));
  if (a.accepted) a.reply();
  return a;
}

test("mode and scope: a record as before is a drive session of its agent, its store entry as before; a streams record of an agent is kept as streams", async (t) => {
  const s = await setup(t);
  const seen = [];
  const legacy = s.session({ browser_gen: 2 });
  const { a } = await handshake(s, legacy, 0, { live: (r, sc) => seen.push(sc) });
  assert.deepEqual([a.mode, a.scope, a.record.mode, a.record.scope], ["drive", "agent", undefined, undefined], "defaults on the result, the body as signed");
  assert.deepEqual(seen, [{ mode: "drive", scope: "agent", key: s.agent }, { mode: "drive", scope: "agent", key: s.agent }], "the live checks see the scope, twice");
  assert.deepEqual(Object.keys(s.store.get().agents[s.agent].live).sort(), ["app_static", "browser_gen", "record_sha256", "resume_n", "session"], "a drive entry, as before");
  const streams = s.session({ browser_gen: 3, mode: "streams", scope: "agent" });
  const b = await scoped(s, streams, s.agent);
  assert.deepEqual([b.mode, b.scope], ["streams", "agent"]);
  assert.equal(s.store.get().agents[`${s.agent}#streams`].live.mode, "streams");
  assert.equal((await scoped(s, streams, s.agent, 1)).accepted.resume_n, 1, "a streams session resumes as streams");
});

test("drive and streams of one agent: two slots (<agent> and <agent>#streams) that coexist, each resuming alone, colliding with nothing", async (t) => {
  const s = await setup(t);
  const SLOT = `${s.agent}#streams`;
  assert.ok(!/[#@]/.test(s.agent) && STREAMS_SLOT_SUFFIX === "#streams", "an agent id ($defs/id: lowercase base32) never contains # or @");
  assert.ok(SLOT !== HOST_SCOPE_KEY && !/^[a-z2-7]{25}[aeimquy4]$/.test(SLOT), "a streams slot is no agent id, nor @host");
  const drive = s.session({ browser_gen: 5 });
  await handshake(s, drive);
  const before = JSON.stringify(s.store.get().agents[s.agent]);
  const chat = s.session({ browser_gen: 2, mode: "streams", scope: "agent" });
  assert.equal((await scoped(s, chat, s.agent)).accepted.browser_gen, 2, "a fresh streams session below the drive session's high: its own slot");
  const st = () => s.store.get().agents;
  assert.equal(JSON.stringify(st()[s.agent]), before, "opening a chat stream leaves the drive session as it was");
  assert.deepEqual([st()[SLOT].high, st()[SLOT].live.session, st()[s.agent].live.session], [2, chat.body.session, drive.body.session], "both live");
  // each resume touches only its own slot
  const streamsBefore = JSON.stringify(st()[SLOT]);
  assert.equal((await handshake(s, drive, 1)).a.accepted.resume_n, 1);
  assert.deepEqual([st()[s.agent].live.resume_n, JSON.stringify(st()[SLOT])], [1, streamsBefore], "the drive resume");
  const driveBefore = JSON.stringify(st()[s.agent]);
  assert.equal((await scoped(s, chat, s.agent, 1)).accepted.resume_n, 1);
  assert.deepEqual([st()[SLOT].live.resume_n, JSON.stringify(st()[s.agent])], [1, driveBefore], "the streams resume");
  // and a host-scope session is a third slot
  await scoped(s, s.session({ browser_gen: 1, scope: "host", mode: "streams", agent: undefined }), HOST_SCOPE_KEY, 0, { currentGrant: () => ({ host_engine: true }) });
  assert.deepEqual(Object.keys(st()).sort(), [s.agent, SLOT, "@host"].sort());
});

test("the store accepts exactly the three slot forms, each with its own live shape", async (t) => {
  const s = await setup(t);
  await handshake(s, s.session({ browser_gen: 2 }));
  const live = { session: newId(), browser_gen: 1, app_static: b64(new Uint8Array(32).fill(3)), record_sha256: b64(new Uint8Array(32).fill(4)), resume_n: 0 };
  const put = (slot, l) => code(() => s.store.commit((st) => { st.agents[slot] = { high: 1, live: l }; }));
  for (const [slot, l, want, why] of [
    [`${s.agent}#streams`, { ...live, mode: "streams" }, "ok", "a streams slot"],
    ["@host", { ...live, mode: "streams" }, "ok", "the host slot"],
    [`${s.agent}#streams`, live, "bad_form", "a streams slot without its mode"],
    [s.agent, { ...live, mode: "streams" }, "bad_form", "a drive slot with a mode"],
    [`${s.agent}#drive`, live, "bad_form", "another suffix"],
    [`${s.agent}#streams#streams`, { ...live, mode: "streams" }, "bad_form", "the suffix twice"],
    ["#streams", { ...live, mode: "streams" }, "bad_form", "no agent"],
    ["@host#streams", { ...live, mode: "streams" }, "bad_form", "@host with the suffix"],
  ]) assert.equal(await put(slot, l), want, why);
});

const ON = { currentGrant: () => ({ host_engine: true }) };

test("scope host: no agent, its compare-and-set under @host beside the agent's, never colliding", async (t) => {
  const s = await setup(t);
  assert.ok(!/@/.test(s.agent) && HOST_SCOPE_KEY === "@host", "an agent id ($defs/id: lowercase base32) never contains @");
  await handshake(s, s.session({ browser_gen: 7 }));
  const seen = [];
  const h = s.session({ browser_gen: 2, ...HOST });
  const a = await scoped(s, h, HOST_SCOPE_KEY, 0, { ...ON, live: (r, sc) => seen.push(sc.key) });
  assert.deepEqual([a.mode, a.scope, a.record.agent, a.accepted.browser_gen], ["streams", "host", undefined, 2], "below the agent's high: its own entry");
  assert.deepEqual(seen, ["@host", "@host"], "the live checks get no agent to look up a grant for");
  const st = s.store.get().agents;
  assert.deepEqual([st["@host"].high, st["@host"].live.session, st["@host"].live.mode, st[s.agent].high], [2, h.body.session, "streams", 7], "two entries, apart");
  assert.equal(await code(() => scoped(s, s.session({ browser_gen: 3, ...HOST }), s.agent, 0, ON)), "bad_form", "a host record on a stream naming an agent");
  assert.equal(await code(() => scoped(s, s.session({ browser_gen: 8 }), HOST_SCOPE_KEY, 0, ON)), "bad_form", "an agent's record on the @host stream");
  assert.equal(await code(() => scoped(s, s.session({ browser_gen: 4, ...HOST, agent: s.agent }), HOST_SCOPE_KEY, 0, ON)), "bad_form", "scope host naming an agent");
  assert.equal(await code(() => scoped(s, s.session({ browser_gen: 4, ...HOST, mode: "drive" }), HOST_SCOPE_KEY, 0, ON)), "bad_form", "scope host, mode drive");
});

test("host scope is the current signed grant's host_engine (absent: refused), and the local switch only narrows", async (t) => {
  const s = await setup(t);
  const host = () => s.session({ ...HOST });
  const before = storeText(s);
  assert.equal(await code(() => scoped(s, host(), HOST_SCOPE_KEY)), "not_granted", "no current grant");
  assert.equal(await code(() => scoped(s, host(), HOST_SCOPE_KEY, 0, { currentGrant: () => ({}) })), "not_granted", "host_engine absent");
  assert.equal(await code(() => scoped(s, host(), HOST_SCOPE_KEY, 0, { currentGrant: () => ({ host_engine: false }) })), "not_granted", "host_engine false");
  assert.equal(await code(() => scoped(s, host(), HOST_SCOPE_KEY, 0, { currentGrant: () => ({}), allowHostScope: true })), "not_granted", "the local switch never widens");
  assert.equal(await code(() => scoped(s, host(), HOST_SCOPE_KEY, 0, { ...ON, allowHostScope: false })), "not_granted", "the local switch narrows");
  let calls = 0;
  const turnedOff = { currentGrant: () => ({ host_engine: ++calls === 1 }) };
  assert.equal(await code(() => scoped(s, host(), HOST_SCOPE_KEY, 0, turnedOff)), "not_granted", "a grant turning it off before the commit");
  assert.equal(calls, 2, "read again inside the commit");
  assert.equal(storeText(s), before, "nothing committed");
  assert.equal((await scoped(s, host(), HOST_SCOPE_KEY, 0, ON)).scope, "host", "host_engine true: accepted");
  assert.equal((await scoped(s, s.session({ mode: "streams", scope: "agent" }), s.agent, 0, { allowHostScope: false })).scope, "agent", "neither touches agent scope");
});

test("a resume keeps its session's mode: a drive session resumed with a streams record of the same session is refused", async (t) => {
  // (the streams record looks in the agent's streams slot, where that session never was)
  const s = await setup(t);
  const drive = s.session({ browser_gen: 5 });
  await handshake(s, drive);
  const { session, app_session_pub, at_ms } = drive.body;
  const as = s.session({ browser_gen: 5, session, app_session_pub, at_ms, mode: "streams", scope: "agent" });
  as.app = drive.app;
  const before = storeText(s);
  assert.equal(await code(() => scoped(s, as, s.agent, 1)), "browser_gen_stale");
  assert.equal(storeText(s), before, "nothing written");
  assert.equal((await handshake(s, drive, 1)).a.accepted.resume_n, 1, "the drive session itself resumes");
});

test("the result's mode is the signed body's alone: a caller's mode or scope is ignored, and a record as before allows no streams", async (t) => {
  const s = await setup(t);
  const legacy = s.session();
  const ctx = { aud: AUD, fleet: s.fleet, chain: s.chain, now: NOW };
  const env = await openBrowserSession(legacy.record, "chachapoly", { ...ctx, mode: "streams", scope: "host", key: "@host" });
  assert.deepEqual([env.mode, env.scope, env.key, allowsStreams(env)], ["drive", "agent", s.agent, false]);
  const st = await openBrowserSession(s.session({ mode: "streams", scope: "agent" }).record, "chachapoly", ctx);
  assert.equal(allowsStreams(st), true);
  assert.equal(allowsStreams({ ...env, mode: "streams" }), false, "a mode laid over a drive result doesn't count: the body's does");
  assert.deepEqual([allowsStreams(null), allowsStreams({ mode: "streams" })], [false, false]);
});

test("allowsStreams on acceptMessage1's result: true for a signed streams record, false for drive or a record as before", async (t) => {
  const s = await setup(t);
  const legacy = (await handshake(s, s.session({ browser_gen: 2 }))).a;
  const d = await scoped(s, s.session({ browser_gen: 3, mode: "drive", scope: "agent" }), s.agent);
  const st = await scoped(s, s.session({ browser_gen: 1, mode: "streams", scope: "agent" }), s.agent);
  assert.deepEqual([allowsStreams(legacy), allowsStreams(d), allowsStreams(st)], [false, false, true]);
  assert.equal(allowsStreams({ ...legacy, mode: "streams" }), false, "a mode laid over a legacy result doesn't count");
});

test("the relay's appRecord: the open's agent is the session's key, @host for a host-scope record; mode and scope in the identity", async (t) => {
  const s = await setup(t);
  const ctx = { aud: AUD, fleet: s.fleet, chain: s.chain, now: NOW, currentGen: () => 3 };
  const row = { host: s.host, account: "acct", account_session: "as" };
  const f = (sess, agent) => ({ role: "app", fleet: s.fleet, session: sess.body.session, agent, browser_gen: sess.body.browser_gen, host_gen: 3, resume_n: 0 });
  const h = s.session(HOST), legacy = s.session();
  const he = await openBrowserSession(h.record, "chachapoly", ctx), le = await openBrowserSession(legacy.record, "chachapoly", ctx);
  const got = appRecord(he, f(h, HOST_SCOPE_KEY), "req", ctx, row);
  assert.deepEqual([got.agent, got.mode, got.scope], ["@host", "streams", "host"]);
  assert.equal(await code(() => appRecord(he, f(h, s.agent), "req", ctx, row)), "bad_form", "a host record under an agent's open");
  assert.deepEqual([appRecord(le, f(legacy, s.agent), "req", ctx, row).mode, appRecord(le, f(legacy, s.agent), "req", ctx, row).scope], ["drive", "agent"]);
  assert.equal(await code(() => appRecord(le, f(legacy, HOST_SCOPE_KEY), "req", ctx, row)), "bad_form", "an agent's record under the @host open");
});
