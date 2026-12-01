// Host to host messages (fleet reachability r2.2 §3, PR plan #6a part 2; lib/fleet/host/peer-messages.mjs): over a
// real peer session on loopback, host A sends frames to host B, whose receiver checks each sb.host-message.v1 and
// delivers it into the recipient's inbox v1 exactly once, answering every msg with a receipt. Grants travel as their
// own frames. The delivery ledger's crash recovery and the frame layer's bounds are rows of their own. No process is
// killed anywhere.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { b64, newId, keyFromSeed, seal, applyChainEntry as apply, hostFingerprint, verifyHostCert, enc, canonText, FleetError, MESSAGE_RATE_PER_MIN, MESSAGE_TEXT_MAX } from "../lib/fleet/index.mjs";
import { lockDir } from "../lib/fleet/host/store.mjs";
import { openChannelStore } from "../lib/fleet/channel/accept.mjs";
import { x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { dialPeer, startListener } from "../lib/fleet/host/listener.mjs";
import { BACKLOG_MAX, CHUNK, DeliveryLedger, PeerGrants, FRAMES_PER_MIN, FRAME_MAX, checkFrame, frameReader, peerMessages, writeFrame } from "../lib/fleet/host/peer-messages.mjs";
import { BODY_MAX } from "../lib/fleet/host/user-turns.mjs";

const AUD = "https://dev.sagebrush.space";
let n = 90;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++ % 250));
const AD = new Uint8Array(0);
const until = async (f, ms = 4000) => { const t0 = Date.now(); while (!f()) { if (Date.now() - t0 > ms) return false; await new Promise((r) => setTimeout(r, 10)); } return true; };
const config = () => ({
  files: { rw: [], ro: [] }, network: { mode: "none", allow: [], lan_allow: [] }, programs: "run", mcp_allow: null, gpu: false,
  resources: { memory_max_mb: 1024, tasks_max: 1024, cpu_weight: 100, cpu_quota_pct: null, io_weight: 100, disk_gb: 10, nofile: 65536 },
  wakes: [], turns: { per_day: 10, wall_s: 7200 },
});

/** A fleet: one native device N, its chain, and hosts in it (certificate, sign key, X25519 key). */
async function fleetOf() {
  const fleet = newId(), ctx = { aud: AUD, fleet };
  const N = key(), nId = newId(), rec = key();
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const chain = (await apply(null, seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N), ctx)).state;
  /** A host (a new id, or another certificate for `host`: its own sign and X25519 keys). */
  const mkHost = async (host = newId()) => {
    const H = key(), encKey = x25519Generate();
    const fp = await hostFingerprint(host, H.raw, encKey.raw);
    const bytes = seal("sb.host-cert.v1", sN, { fleet, aud: AUD, chain_seq: 0, host, sign_key: b64(H.raw), enc_key: b64(encKey.raw), fingerprint: b64(fp), name: "box", at_ms: 1 }, N);
    return { host, H, encKey, bytes, cert: await verifyHostCert(bytes, { aud: AUD, fleet, chain }) };
  };
  /** A host grant signed by N: `agents` [{ agent, broker, tags }], one tag set for the grant. */
  const grant = (h, agents, { gen = 1, tags } = {}) => {
    const now = Date.now();
    const tagIds = tags ?? [...new Set(agents.flatMap((a) => a.tags))];
    const body = { fleet, aud: AUD, host: h.host, gen, cert: h.cert.hash, chain_seq: 0, at_ms: now - 1000, not_before_ms: now - 1000, not_after_ms: now + 3_600_000, auth_time_ms: now - 1000,
      agents: agents.map((a, i) => ({ agent: a.agent, name: `w${i}`, client: "claude", root: false, tags: a.tags, workspace: [{ path: "/Course", access: "write" }], broker: a.broker, spend_cap_cents: 0, config_schema: 1, config: config() })),
      tags: tagIds.map((t, i) => ({ tag: t, name: `t${i}` })), subscriptions: [], offline: { revocation_check_s: 900, horizon_s: 3600 } };
    return { bytes: seal("sb.host-grant.v1", sN, body, N), body };
  };
  return { fleet, chain, mkHost, grant };
}

/**
 * B listens, runs peerMessages; A dials B. Returns helpers: send(frame) from A, the receipts A got, B's inbox.
 * opts: { bAgents, aAgents (grants' entries), active (B's active agents), skipGrant }.
 */
async function pair(t, { aGen = 1 } = {}) {
  const F = await fleetOf();
  const A = await F.mkHost(), B = await F.mkHost();
  const tag = newId(), aAgent = newId(), bAgent = newId(), bOther = newId(), bQuiet = newId();
  const gA = F.grant(A, [{ agent: aAgent, broker: ["messages"], tags: [tag] }], { gen: aGen });
  const otherTag = newId();
  const gB = F.grant(B, [{ agent: bAgent, broker: ["messages"], tags: [tag] }, { agent: bOther, broker: ["messages"], tags: [otherTag] }, { agent: bQuiet, broker: ["browser"], tags: [tag] }]);
  const stateDir = mkdtempSync(join(tmpdir(), "fleet-peermsg-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  const active = new Set([bAgent, bOther, bQuiet]);
  const audits = [];
  let chainState = F.chain;
  const syncs = [];
  // (B's revocation check, as the listener's peerLive: a certificate hash in `revoked` fails; `gate.wait`, when set, stalls it)
  const revoked = new Set(), gate = { wait: null };
  const peerLive = async (c) => { if (gate.wait) await gate.wait; if (revoked.has(c.hash)) throw new FleetError("host_revoked", "revoked"); };
  const PM = peerMessages({ self: { host: B.host, aud: AUD, fleet: F.fleet }, stateDir, chain: () => chainState, peerLive, ownGrant: () => ({ gen: gB.body.gen, body: gB.body }),
    ownGrantBytes: () => gB.bytes, active: (a) => active.has(a), marks: { isDelivered: () => false }, syncChain: () => syncs.push(1), audit: (l) => audits.push(l) });
  const ldir = mkdtempSync(join(tmpdir(), "fleet-peermsg-l-"));
  const lock = await lockDir(ldir);
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host: B.host, aud: AUD, fleet: F.fleet }, encKey: B.encKey, cert: B.cert, chain: () => F.chain,
    store: openChannelStore(ldir, lock), live: () => {}, peerLive: () => {}, onSession: (s) => PM.handler(s), intervalMs: 3_600_000 });
  t.after(async () => { await L.close(); await lock.release(); rmSync(ldir, { recursive: true, force: true }); });
  const url = `ws://127.0.0.1:${L.addresses()[0].port}`;
  /** A session dialed to B as host certificate h (A's, or another of A's), signing as h, and its helpers. */
  const connect = async (h, g0) => {
    const sa = await dialPeer({ self: { host: h.host, aud: AUD, fleet: F.fleet }, encKey: h.encKey, certBytes: h.bytes, target: { certBytes: B.bytes, url }, chain: F.chain, peerLive: () => {} });
    const got = [];
    const reader = frameReader();
    sa.deliver((ct) => { const f = reader.push(sa.cipher.receive.decrypt(AD, ct)); if (f) got.push(f); });
    const hs = { kind: "host", id: h.host, alg: "ed25519", key: h.H.key };
    const msg = (extra = {}, { channel = sa.hash } = {}) => {
      const now = Date.now();
      return { fleet: F.fleet, aud: AUD, from_host: h.host, from_agent: aAgent, to_host: B.host, to_agent: bAgent, id: newId(), at_ms: now - 1000, not_after_ms: now + 600_000,
        channel, chain_seq: F.chain.seq, head_hash: F.chain.hashes[F.chain.seq], grant_gen: g0.body.gen, grant_digest: null, text: "the lattice run finished", ...extra };
    };
    // (grant_digest: the SHA-256 of the grant's signed bytes, as B's PeerGrants records it from the same bytes)
    const sealMsg = async (body) => seal("sb.host-message.v1", hs, body, h.H);
    const receipts = () => got.filter((f) => f.op === "receipt");
    const sendMsg = async (body) => {
      const before = receipts().length;
      writeFrame(sa, { v: 1, op: "msg", id: body.id, env: b64(await sealMsg(body)) });
      assert.ok(await until(() => receipts().length > before), "a receipt arrives");
      return receipts().at(-1);
    };
    const sendGrant = async (g = g0) => { writeFrame(sa, { v: 1, op: "grant", grant: b64(g.bytes) }); await until(() => PM.grants.held(h.host, h.cert.hash)?.gen === g.body.gen, 2000); };
    return { sa, got, msg, sendMsg, sendGrant, digestOf: () => PM.grants.held(h.host, h.cert.hash)?.digest ?? null };
  };
  const inbox = (agent = bAgent) => { const d = join(stateDir, "inbox", agent); return existsSync(d) ? readdirSync(d).filter((x) => x.endsWith(".json")).map((x) => JSON.parse(readFileSync(join(d, x), "utf8"))) : []; };
  const cA = await connect(A, gA);
  return { F, A, B, PM, ...cA, connect, tag, inbox, gA, gB, aAgent, bAgent, bOther, bQuiet, active, audits, stateDir, setChain: (c) => { chainState = c; }, syncs, revoked, gate,
    held: () => PM.grants.held(A.host, A.cert.hash) };
}

test("a message from an agent on another host is delivered into the recipient's inbox exactly once: delivered receipt, from <agent>@<host>, thread per sender; a resend of the same id answers delivered again and writes nothing; the audit holds no text", async (t) => {
  const P = await pair(t);
  assert.ok(await until(() => P.got.some((f) => f.op === "grant")), "B sends its own grant on the session's open");
  await P.sendGrant();
  const m = P.msg({ grant_digest: P.digestOf() });
  const r = await P.sendMsg(m);
  assert.deepEqual({ status: r.status, id: r.id }, { status: "delivered", id: m.id });
  const box = P.inbox();
  assert.equal(box.length, 1);
  assert.equal(box[0].body, "the lattice run finished");
  assert.deepEqual(box[0].from, { kind: "agent", name: `${P.aAgent}@${P.A.host}` });
  assert.equal(box[0].thread, `peer:${P.A.host}:${P.aAgent}`);
  const r2 = await P.sendMsg(m);
  assert.equal(r2.status, "delivered", "the same id again: delivered (idempotent)");
  assert.equal(P.inbox().length, 1, "and nothing new written");
  assert.ok(!JSON.stringify(P.audits).includes("lattice"), "the audit never holds the text");
  for (const a of P.audits.filter((x) => x.peer_message)) assert.deepEqual(Object.keys(a.peer_message).sort(), ["host", "id", "reason", "status"], "metadata only: no text, no envelope");
});

test("the sender's grant: not held yet -> retry grant_first (then, after the grant frame, the same id is delivered); an older generation than held -> refused stale_generation (final); a grant frame at the held generation with other bytes changes nothing", async (t) => {
  const P = await pair(t, { aGen: 2 });
  const m = P.msg({ grant_digest: b64(new Uint8Array(32).fill(1)) });
  const r = await P.sendMsg(m);
  assert.deepEqual([r.status, r.reason], ["retry", "grant_first"]);
  await P.sendGrant();
  const ok = await P.sendMsg({ ...m, grant_digest: P.digestOf() });
  assert.equal(ok.status, "delivered");
  const old = await P.sendMsg(P.msg({ grant_gen: 1, grant_digest: P.digestOf() }));
  assert.deepEqual([old.status, old.reason], ["refused", "stale_generation"]);
  const ahead = await P.sendMsg(P.msg({ grant_gen: 3, grant_digest: P.digestOf() }));
  assert.deepEqual([ahead.status, ahead.reason], ["retry", "grant_first"], "a newer generation than held: send it first");
  const held = P.held();
  // (an older grant frame never rolls the held one back)
  const older = P.F.grant(P.A, [{ agent: P.aAgent, broker: ["messages"], tags: [newId()] }], { gen: 1 });
  writeFrame(P.sa, { v: 1, op: "grant", grant: b64(older.bytes) });
  assert.ok(await until(() => P.audits.filter((a) => a.peer_grant?.refused === "stale_generation").length >= 1));
  assert.equal(P.held().gen, 2, "still the newer one");
  const same = P.F.grant(P.A, [{ agent: P.aAgent, broker: ["messages"], tags: [newId()] }], { gen: 2 });
  writeFrame(P.sa, { v: 1, op: "grant", grant: b64(same.bytes) });
  assert.ok(await until(() => P.audits.filter((a) => a.peer_grant?.refused === "stale_generation").length >= 2));
  assert.equal(P.held().digest, held.digest, "the held grant is unchanged");
});

test("a held grant binds the certificate it names: a session under another certificate of the same host can't use it (not delivered), and that certificate's own grant is held beside it at any generation; the converse holds too", async (t) => {
  const P = await pair(t);
  await P.sendGrant();
  const A2 = await P.F.mkHost(P.A.host); // (the same host id, its own sign and X25519 keys)
  assert.notEqual(A2.cert.hash, P.A.cert.hash);
  const g2 = P.F.grant(A2, [{ agent: P.aAgent, broker: ["messages"], tags: [P.tag] }], { gen: 1 });
  const C2 = await P.connect(A2, g2);
  // (under C2, claiming C1's grant: generation and digest)
  const stolen = await C2.sendMsg(C2.msg({ grant_gen: P.gA.body.gen, grant_digest: P.digestOf() }));
  assert.notEqual(stolen.status, "delivered", "C1's grant isn't C2's");
  assert.equal(P.inbox().length, 0);
  // (C2's own grant, at the same generation as C1's: held beside it, not refused by C1's)
  await C2.sendGrant();
  assert.equal(P.PM.grants.held(A2.host, A2.cert.hash)?.gen, 1, "C2's grant is held");
  assert.notEqual(C2.digestOf(), P.digestOf());
  assert.equal((await C2.sendMsg(C2.msg({ grant_digest: C2.digestOf() }))).status, "delivered", "C2 with its own grant");
  // (the converse: C2's newer grant held, C1's session claims it)
  const g2b = P.F.grant(A2, [{ agent: P.aAgent, broker: ["messages"], tags: [P.tag] }], { gen: 2 });
  await C2.sendGrant(g2b);
  assert.equal(P.PM.grants.held(A2.host, A2.cert.hash).gen, 2);
  const back = await P.sendMsg(P.msg({ grant_gen: 2, grant_digest: C2.digestOf() }));
  assert.notEqual(back.status, "delivered", "C2's grant isn't C1's");
  const back1 = await P.sendMsg(P.msg({ grant_gen: 1, grant_digest: b64(new Uint8Array(32).fill(9)) }));
  assert.notEqual(back1.status, "delivered");
  assert.equal(P.held().gen, 1, "C1's own grant is unchanged");
  assert.equal(P.inbox().length, 1, "only C2's own message was delivered");
  // (on disk: a grant file under another certificate's name is never taken as that certificate's)
  const gdir = join(P.stateDir, "peer", "grants");
  writeFileSync(join(gdir, `${P.A.host}.${A2.cert.hash}.json`), readFileSync(join(gdir, `${P.A.host}.${P.A.cert.hash}.json`)));
  assert.equal(new PeerGrants(gdir).held(P.A.host, A2.cert.hash), null);
  assert.equal(new PeerGrants(gdir).held(P.A.host, P.A.cert.hash).gen, 1);
});

test("a peer revoked in this host's chain is refused at once, before the session's next recheck: its next message is refused host_revoked (final) and writes nothing, and its grant frames are refused too", async (t) => {
  const P = await pair(t);
  await P.sendGrant();
  assert.equal((await P.sendMsg(P.msg({ grant_digest: P.digestOf() }))).status, "delivered");
  P.revoked.add(P.A.cert.hash);
  const r = await P.sendMsg(P.msg({ grant_digest: P.digestOf() }));
  assert.deepEqual([r.status, r.reason], ["refused", "host_revoked"]);
  assert.equal(P.inbox().length, 1, "nothing more written");
  writeFrame(P.sa, { v: 1, op: "grant", grant: b64(P.F.grant(P.A, [{ agent: P.aAgent, broker: ["messages"], tags: [P.tag] }], { gen: 2 }).bytes) });
  assert.ok(await until(() => P.audits.some((a) => a.peer_session?.refused === "host_revoked" && a.peer_session.op === "grant")));
  assert.equal(P.held().gen, 1, "the grant frame changed nothing");
  assert.throws(() => peerMessages({ self: { host: P.B.host, aud: AUD, fleet: P.F.fleet }, stateDir: P.stateDir }), (e) => e.code === "bad_form", "the revocation check is required");
});

test("frames received and not yet handled are bounded: with the checks stalled, BACKLOG_MAX frames wait, and one more closes the session (1008)", async (t) => {
  const P = await pair(t);
  assert.ok(await until(() => P.got.some((f) => f.op === "grant")));
  let release;
  P.gate.wait = new Promise((r) => { release = r; });
  t.after(() => release());
  const rcpt = () => ({ v: 1, op: "receipt", id: newId(), status: "delivered" });
  for (let i = 0; i < BACKLOG_MAX; i++) writeFrame(P.sa, rcpt());
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(P.sa.closed, false, "BACKLOG_MAX waiting: still open");
  writeFrame(P.sa, rcpt());
  assert.ok(await until(() => P.sa.closed), "one more: closed");
  assert.ok(P.audits.some((a) => a.peer_session?.closed === "limit"));
});

test("a host message's text bound is inbox v1's body bound: a message the core accepts always fits the inbox (a drift between the two fails here)", () => {
  assert.equal(MESSAGE_TEXT_MAX, BODY_MAX);
});

test("checkAgentMessage's refusals reach the sender as final receipts: no messages right on the recipient, no shared tag, the recipient inactive, a message bound to another channel, a frame id that isn't the envelope's; text over the inbox's BODY_MAX is refused limit", async (t) => {
  const P = await pair(t);
  await P.sendGrant();
  const d = P.digestOf();
  const cases = [
    ["not opted in", P.msg({ to_agent: P.bQuiet, grant_digest: d }), "not_granted"],
    ["no shared tag", P.msg({ to_agent: P.bOther, grant_digest: d }), "not_granted"],
    ["another channel", P.msg({ grant_digest: d, channel: b64(new Uint8Array(32).fill(5)) }), "not_granted"],
    ["text over BODY_MAX", P.msg({ grant_digest: d, text: "x".repeat(BODY_MAX + 1) }), "limit"],
  ];
  for (const [what, m, want] of cases) {
    const r = await P.sendMsg(m);
    assert.deepEqual([r.status, r.reason], ["refused", want], what);
  }
  P.active.delete(P.bAgent);
  const inactive = await P.sendMsg(P.msg({ grant_digest: d }));
  assert.deepEqual([inactive.status, inactive.reason], ["refused", "not_granted"], "the recipient inactive");
  P.active.add(P.bAgent);
  // (a frame whose id isn't the envelope's)
  const m = P.msg({ grant_digest: d });
  const before = P.got.filter((f) => f.op === "receipt").length;
  const otherId = newId();
  writeFrame(P.sa, { v: 1, op: "msg", id: otherId, env: b64(seal("sb.host-message.v1", { kind: "host", id: P.A.host, alg: "ed25519", key: P.A.H.key }, m, P.A.H)) });
  assert.ok(await until(() => P.got.filter((f) => f.op === "receipt").length > before));
  const r = P.got.filter((f) => f.op === "receipt").at(-1);
  assert.deepEqual([r.id, r.status, r.reason], [otherId, "refused", "bad_form"]);
  assert.equal(P.inbox().length, 0, "nothing delivered by any of these");
});

test("transient outcomes are retries: past MESSAGE_RATE_PER_MIN from one sending agent -> retry rate with retry_after_ms; a chain ahead of this host's -> retry chain_first, and a chain sync is asked for", async (t) => {
  const P = await pair(t);
  await P.sendGrant();
  const d = P.digestOf();
  for (let i = 0; i < MESSAGE_RATE_PER_MIN; i++) assert.equal((await P.sendMsg(P.msg({ grant_digest: d }))).status, "delivered", `message ${i}`);
  const r = await P.sendMsg(P.msg({ grant_digest: d }));
  assert.equal(r.status, "retry"); assert.equal(r.reason, "rate"); assert.ok(r.retry_after_ms > 0);
  const ahead = await P.sendMsg(P.msg({ grant_digest: d, chain_seq: P.F.chain.seq + 1, from_agent: P.aAgent }));
  assert.deepEqual([ahead.status, ahead.reason], ["retry", "chain_first"]);
  assert.ok(P.syncs.length >= 1, "a chain sync was asked for");
});

test("the frame layer: a grant larger than one Noise message is split and reassembled; a frame over FRAME_MAX, an unknown op, a malformed shape or a bad header closes the session (1008); FRAMES_PER_MIN bounds a session", async (t) => {
  // (pure: shapes and reassembly)
  const big = { v: 1, op: "grant", grant: "A".repeat(CHUNK * 2 + 10) };
  const parts = [];
  writeFrame({ closed: false, sink: { write: (b) => parts.push(b) }, cipher: { send: { encrypt: (_a, p) => p } } }, big);
  assert.equal(parts.length, 3, "three chunks");
  const r = frameReader();
  assert.equal(r.push(parts[0]), null); assert.equal(r.push(parts[1]), null);
  assert.deepEqual(r.push(parts[2]), big);
  assert.throws(() => r.push(new Uint8Array([2, 1])), (e) => e.code === "bad_form", "a bad header");
  assert.throws(() => { const x = frameReader(); for (let i = 0; i < Math.ceil(FRAME_MAX / CHUNK) + 1; i++) x.push(new Uint8Array(CHUNK + 1).fill(1)); }, (e) => e.code === "limit", "over FRAME_MAX");
  for (const bad of [{ v: 1, op: "nope" }, { v: 2, op: "grant", grant: "x" }, { v: 1, op: "msg", id: "x", env: "y" }, { v: 1, op: "receipt", id: newId(), status: "refused" },
    { v: 1, op: "receipt", id: newId(), status: "delivered", extra: 1 }, { v: 1, op: "grant", grant: "" }]) {
    assert.throws(() => checkFrame(bad), (e) => e.code === "bad_form", JSON.stringify(bad));
  }
  // (live: an unknown op closes the session)
  const P = await pair(t);
  const ct = P.sa.cipher.send.encrypt(AD, new Uint8Array([0, ...enc(canonText({ v: 1, op: "nope" }))]));
  P.sa.sink.write(ct);
  assert.ok(await until(() => P.sa.closed), "closed (1008)");
  // (live: more than FRAMES_PER_MIN frames in a minute closes the session)
  const Q = await pair(t);
  const rcpt = { v: 1, op: "receipt", id: newId(), status: "delivered" };
  // (in batches under BACKLOG_MAX, each handled before the next: the rate bound, not the backlog's, closes it)
  for (let i = 0; i <= FRAMES_PER_MIN && !Q.sa.closed; i++) { writeFrame(Q.sa, rcpt); if (i % 8 === 7) await new Promise((r) => setTimeout(r, 15)); }
  assert.ok(await until(() => Q.sa.closed), "closed past FRAMES_PER_MIN");
  assert.ok(Q.audits.some((a) => a.peer_session?.closed === "rate"), "by the rate bound");
});

test("the delivery ledger finishes what a crash left: a pending entry whose file never landed is written at its seq; one whose file landed, or was refused, or that the turn marks delivered, isn't written again; entries whose message expired are compacted away; a seq another writer holds is skipped", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "fleet-ledger-"));
  const pdir = join(stateDir, "peer");
  mkdirSync(pdir, { recursive: true });
  const host = newId(), agent = newId();
  const m = (body) => ({ at: "2026-12-01T00:00:00.000Z", thread: "peer:x:y", body, from: { kind: "agent", name: "a@b" } });
  const now = Date.now();
  const delivered = new Set();
  const lines = [
    { k: "pending", from_host: host, id: newId(), agent, seq: 1001, not_after_ms: now + 60_000, m: m("never landed") },
    { k: "pending", from_host: host, id: newId(), agent, seq: 1002, not_after_ms: now + 60_000, m: m("landed") },
    { k: "pending", from_host: host, id: newId(), agent, seq: 1003, not_after_ms: now + 60_000, m: m("refused") },
    { k: "pending", from_host: host, id: newId(), agent, seq: 1004, not_after_ms: now + 60_000, m: m("acked") },
    { k: "pending", from_host: host, id: newId(), agent, seq: 1005, not_after_ms: now - 1, m: m("expired") },
    { k: "pending", from_host: host, id: newId(), agent, seq: 1006, not_after_ms: now + 60_000, m: m("taken seq") },
  ];
  const inbox = join(stateDir, "inbox", agent);
  mkdirSync(join(inbox, "refused"), { recursive: true });
  writeFileSync(join(inbox, "1002.json"), JSON.stringify({ seq: 1002, ...m("landed") }));
  writeFileSync(join(inbox, "refused", "1003.json"), JSON.stringify({ seq: 1003, ...m("refused") }));
  delivered.add(1004);
  writeFileSync(join(inbox, "1006.json"), JSON.stringify({ seq: 1006, ...m("another writer's message") }));
  writeFileSync(join(pdir, "delivered.jsonl"), lines.map((l) => JSON.stringify(l)).join("\n") + "\n{\"torn");
  const L = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: (_a, s) => delivered.has(s) }, now: () => now });
  assert.equal(JSON.parse(readFileSync(join(inbox, "1001.json"), "utf8")).body, "never landed", "written at its own seq");
  assert.equal(JSON.parse(readFileSync(join(inbox, "1006.json"), "utf8")).body, "another writer's message", "another writer's file is never overwritten");
  assert.equal(JSON.parse(readFileSync(join(inbox, "1007.json"), "utf8")).body, "taken seq", "the crashed message lands at the next free seq");
  assert.equal(readdirSync(inbox).filter((x) => x.endsWith(".json")).sort().join(), "1001.json,1002.json,1006.json,1007.json", "nothing else written (1003 refused, 1004 acked, 1005 expired)");
  assert.equal(L.state(host, lines[0].id), "done");
  assert.equal(L.state(host, lines[4].id), null, "the expired entry is gone");
  // (a seq another writer holds is skipped, never overwritten)
  writeFileSync(join(inbox, `${now}.json`), "{}");
  const seq = L.deliver({ from_host: host, id: newId(), agent, not_after_ms: now + 60_000, m: m("next") });
  assert.equal(seq, now + 1);
  assert.equal(readFileSync(join(inbox, `${now}.json`), "utf8"), "{}");
  // (reopened: the same state, nothing written twice)
  const L2 = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: () => false }, now: () => now });
  assert.equal(L2.state(host, lines[0].id), "done");
  assert.equal(readdirSync(inbox).filter((x) => x.endsWith(".json")).length, 6);
  rmSync(stateDir, { recursive: true, force: true });
});
