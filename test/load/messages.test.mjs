// Messaging under load, on one host: the activity the host must carry easily, through the real outbox, peerMessages
// (localMany), the sender's batch path and agentSend. Each row checks that every message is delivered exactly once
// with its own outcome and none times out, reports p50 / p99 (enqueue to outcome) as a diagnostic, and holds a time
// budget: 1000 messages within MANY_BUDGET_MS, a 100-recipient broadcast within BROADCAST_BUDGET_MS. No process is killed.
// It runs alone, in CI's messages-load job (not under test/*.test.mjs): the budgets measure the host's messaging, not
// the other test files sharing the disk.

import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "../host-linux-only.mjs";
import { newId, MESSAGE_RATE_PER_MIN } from "../../lib/fleet/index.mjs";
import { agentSend } from "../../lib/fleet/host/agent-send.mjs";
import { Outbox } from "../../lib/fleet/host/outbox.mjs";
import { RATE_RETRY_MS, peerMessages } from "../../lib/fleet/host/peer-messages.mjs";
import { sender } from "../../lib/fleet/host/sender.mjs";
import { tmpDir } from "../tmp-dirs.mjs";

/**
 * The time budgets. The targets: 1000 messages in a few seconds, a 100-recipient broadcast under 5 s. The first has
 * room for a busy disk (each message's files are synced) and still fails one message per sync in a row (35 s).
 */
const MANY_BUDGET_MS = 20_000;
const BROADCAST_BUDGET_MS = 5_000;

const SELF = { host: newId(), aud: "https://dev.sagebrush.space", fleet: newId() };

/**
 * One host's messaging for `agents` (all granted `messages`, one shared tag). `clock` is peerMessages' (the rate's)
 * and the sender's clock. took(id) is a message's time from its send to its batch's answer (a broadcast's recipient: by its bid);
 * the sender's waits are kept in `wakes`, run by the row.
 */
function loadHost(t, agents, { clock = { now: Date.now() } } = {}) {
  const stateDir = tmpDir("sb-load-"), tag = newId();
  const grant = { host: SELF.host, not_before_ms: Date.now() - 1000, not_after_ms: Date.now() + 3_600_000, tags: [{ tag, name: "n" }],
    agents: agents.map((agent) => ({ agent, broker: ["messages"], tags: [tag] })) };
  const outbox = new Outbox(stateDir, { self: SELF.host });
  const pm = peerMessages({ self: SELF, stateDir, now: () => clock.now, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {},
    ownGrant: () => ({ gen: 1, body: grant }), active: () => true, marks: { isDelivered: () => false }, keepLocal: (id) => outbox.keeps(id) });
  const sentAt = new Map(), answeredAt = new Map(), wakes = [];
  const localMany = async (ms) => {
    const rs = await pm.localMany(ms);
    const at = performance.now();
    rs.forEach((r, i) => { if (r.status !== "retry") answeredAt.set(ms[i].bid ?? ms[i].id, at); });
    return rs;
  };
  const snd = sender({ self: SELF, outbox, now: () => clock.now, local: (m) => pm.local(m), localMany, localDelivered: (id) => pm.localDelivered(id), resolve: async () => null,
    timers: { set: (fn) => { wakes.push(fn); return wakes.length; }, clear: () => {} }, hub: { peers: new Map() },
    sign: async () => { throw new Error("never signed"); }, chain: () => ({ seq: 0, hashes: [""] }), ownGrant: async () => ({ gen: 1, digest: "d" }) });
  t.after(() => snd.stop());
  const api = agentSend({ self: SELF.host, outbox, sender: snd, grantEntry: (a) => grant.agents.find((e) => e.agent === a) ?? null, active: () => true });
  const send = async (from, req) => { const at = performance.now(), r = await api.send(from, req); sentAt.set(r.id, at); return r; };
  const took = (id) => answeredAt.get(id) - sentAt.get(id);
  const broadcast = (from, req) => { const at = performance.now(), r = api.broadcast(from, req); sentAt.set(r.id, at); return r; };
  /** Agent a's inbox: the texts of its records. */
  const inbox = (a) => (existsSync(join(stateDir, "inbox", a))
    ? readdirSync(join(stateDir, "inbox", a)).filter((f) => f.endsWith(".json")).map((f) => JSON.parse(readFileSync(join(stateDir, "inbox", a, f), "utf8")).body)
    : []);
  return { stateDir, outbox, snd, api, send, broadcast, inbox, took, wakes };
}

/** p50 / p99 / max of the times, in ms. */
function spread(times) {
  const xs = [...times].sort((a, b) => a - b), at = (q) => Math.round(xs[Math.min(xs.length - 1, Math.floor(q * xs.length))]);
  return { n: xs.length, p50: at(0.5), p99: at(0.99), max: Math.round(xs.at(-1)) };
}

test("load: 100 senders send 10 messages each to 100 agents of one host, all at once; all 1000 delivered exactly once, each with its own outcome, none timed out, within the budget", { timeout: 120_000 }, async (t) => {
  const senders = Array.from({ length: 100 }, newId), recips = Array.from({ length: 100 }, newId);
  const H = loadHost(t, [...senders, ...recips]);
  const t0 = performance.now();
  const ids = (await Promise.all(senders.flatMap((from, s) => Array.from({ length: 10 }, (_, i) => H.send(from, { to: recips[(s + i) % 100], text: `${s}/${i}` }))))).map((r) => r.id);
  const queued = performance.now() - t0;
  await H.snd.idle();
  const ms = performance.now() - t0;
  assert.equal(H.wakes.length, 0, "no message waited (no retry, no timeout)");
  for (const id of ids) assert.equal(H.outbox.outcome(id)?.status, "delivered", id);
  for (let r = 0; r < 100; r++) {
    const want = senders.flatMap((_, s) => Array.from({ length: 10 }, (_, i) => i).filter((i) => (s + i) % 100 === r).map((i) => `${s}/${i}`));
    assert.deepEqual(H.inbox(recips[r]).sort(), want.sort(), "each message exactly once, at its recipient");
  }
  assert.equal(readdirSync(join(H.stateDir, "outbox", "pending")).length, 0);
  const sp = spread(ids.map((id) => H.took(id)));
  t.diagnostic(JSON.stringify({ messages: 1000, queued_ms: Math.round(queued), total_ms: Math.round(ms), ...sp }));
  assert.ok(ms < MANY_BUDGET_MS, `1000 messages in ${Math.round(ms)} ms (budget ${MANY_BUDGET_MS})`);
});

test("load: one sender to 100 agents of one host at once; as ONE broadcast, all 100 delivered exactly once within the budget; as 100 separate sends, all 100 accepted (none refused or dropped), the first 60 delivered, the rest wait out the rate and are then delivered exactly once", { timeout: 120_000 }, async (t) => {
  const from = newId(), recips = Array.from({ length: 100 }, newId);
  const clock = { now: Date.now() };
  const H = loadHost(t, [from, ...recips], { clock });
  // (the broadcast)
  const t0 = performance.now();
  const b = H.broadcast(from, { to: recips, text: "to all" });
  await H.snd.idle();
  const ms = performance.now() - t0;
  const st = H.api.status(from, b.id);
  assert.equal(st.status, "done");
  assert.equal(Object.values(st.recipients).filter((x) => x.status === "delivered").length, 100);
  for (const r of recips) assert.deepEqual(H.inbox(r), ["to all"], "exactly once");
  t.diagnostic(JSON.stringify({ broadcast_recipients: 100, total_ms: Math.round(ms) }));
  assert.ok(ms < BROADCAST_BUDGET_MS, `a 100-recipient broadcast in ${Math.round(ms)} ms (budget ${BROADCAST_BUDGET_MS})`);
  // (100 separate sends in the next minute: the broadcast counted once, so MESSAGE_RATE_PER_MIN - 1 pass now)
  clock.now += 61_000;
  const ids = (await Promise.all(recips.map((to, i) => H.send(from, { to, text: `one ${i}` })))).map((r) => r.id);
  await H.snd.idle();
  const now = ids.filter((id) => H.outbox.outcome(id)?.status === "delivered").length;
  assert.equal(now, MESSAGE_RATE_PER_MIN);
  assert.ok(ids.every((id) => ["delivered", "pending"].includes(H.outbox.outcome(id)?.status)), "none refused");
  assert.ok(H.wakes.length > 0, "the rest wait, as the rate asks");
  // (the rate's window passes: the sender's wait runs, the rest are delivered, none twice)
  clock.now += RATE_RETRY_MS;
  H.wakes.splice(0).forEach((fn) => fn());
  await H.snd.idle();
  for (const id of ids) assert.equal(H.outbox.outcome(id)?.status, "delivered");
  recips.forEach((r, i) => assert.deepEqual(H.inbox(r), ["to all", `one ${i}`], "exactly once"));
});

test("load: one agent's backlog never holds another's messages: 200 queued by one agent (60 delivered, 140 waiting for its rate) and a message sent after them by another is delivered at once, not after the wait", { timeout: 120_000 }, async (t) => {
  const busy = newId(), other = newId(), recips = Array.from({ length: 100 }, newId);
  const clock = { now: Date.now() };
  const H = loadHost(t, [busy, other, ...recips], { clock });
  const ids = (await Promise.all(Array.from({ length: 200 }, (_, i) => H.send(busy, { to: recips[i % 100], text: `b${i}` })))).map((r) => r.id);
  await H.snd.idle();
  assert.equal(ids.filter((id) => H.outbox.outcome(id)?.status === "delivered").length, MESSAGE_RATE_PER_MIN);
  const after = await H.send(other, { to: recips[0], text: "not held" });
  await H.snd.idle();
  assert.equal(H.outbox.outcome(after.id)?.status, "delivered", "not behind the other agent's wait");
  assert.equal(ids.filter((id) => H.outbox.outcome(id)?.status === "pending").length, 140, "the backlog still waits");
  // (and the backlog goes on as the minutes pass, MESSAGE_RATE_PER_MIN a minute, each once)
  for (let i = 0; i < 3; i++) { clock.now += RATE_RETRY_MS; H.wakes.splice(0).forEach((fn) => fn()); await H.snd.idle(); }
  for (const id of ids) assert.equal(H.outbox.outcome(id)?.status, "delivered");
  recips.forEach((r, i) => assert.equal(H.inbox(r).length, r === recips[0] ? 3 : 2));
});
