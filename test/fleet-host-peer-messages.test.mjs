// Host to host messages (fleet reachability r2.2 §3, PR plan #6a part 2; lib/fleet/host/peer-messages.mjs): over a
// real peer session on loopback, host A sends frames to host B, whose receiver checks each sb.host-message.v1 and
// delivers it into the recipient's inbox v1 exactly once, answering every msg with a receipt. Grants travel as their
// own frames. The delivery ledger's crash recovery and the frame layer's bounds are rows of their own. No process is
// killed anywhere.
import assert from "node:assert/strict";
import fs, { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { b64, newId, keyFromSeed, seal, applyChainEntry as apply, hostFingerprint, verifyHostCert, enc, canonText, FleetError, MESSAGE_RATE_PER_MIN, MESSAGE_TEXT_MAX } from "../lib/fleet/index.mjs";
import { lockDir } from "../lib/fleet/host/store.mjs";
import { openChannelStore } from "../lib/fleet/channel/accept.mjs";
import { x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { dialPeer, startListener } from "../lib/fleet/host/listener.mjs";
import { BACKLOG_MAX, CHUNK, ENV_MAX, DeliveryLedger, PeerGrants, FRAMES_PER_MIN, FRAME_MAX, checkFrame, frameReader, peerMessages, writeFrame } from "../lib/fleet/host/peer-messages.mjs";
import { BODY_MAX, INBOX_MAX } from "../lib/fleet/host/user-turns.mjs";

const AUD = "https://dev.sagebrush.space";
// (these rows admit no browser: a browser record reaching the recheck is refused)
const noBrowsers = () => { throw new FleetError("bad_form", "no browser in these rows"); };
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
async function pair(t, { aGen = 1, fsx } = {}) {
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
  // (`revokedIn`: a chain object -> the certificate hashes it revokes, so a check is against the chain it began with;
  //  `gate.entered` resolves when a check begins)
  const revoked = new Set(), revokedIn = new Map(), gate = { wait: null, entered: null, enter: () => {} };
  const peerLive = async (c) => {
    const ch = chainState;
    gate.enter();
    if (gate.wait) { const w = gate.wait; gate.wait = null; await w; }
    if (revoked.has(c.hash) || revokedIn.get(ch)?.has(c.hash)) throw new FleetError("host_revoked", "revoked");
  };
  const PM = peerMessages({ self: { host: B.host, aud: AUD, fleet: F.fleet }, stateDir, chain: () => chainState, peerLive, ownGrant: () => ({ gen: gB.body.gen, body: gB.body }),
    ownGrantBytes: () => gB.bytes, active: (a) => active.has(a), marks: { isDelivered: () => false }, syncChain: () => syncs.push(1), audit: (l) => audits.push(l), fsx });
  const ldir = mkdtempSync(join(tmpdir(), "fleet-peermsg-l-"));
  const lock = await lockDir(ldir);
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host: B.host, aud: AUD, fleet: F.fleet }, encKey: B.encKey, cert: B.cert, chain: () => F.chain,
    store: openChannelStore(ldir, lock), live: () => {}, peerLive: () => {}, recheckRecord: noBrowsers, onSession: (s) => PM.handler(s), intervalMs: 3_600_000 });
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
  return { F, A, B, PM, ...cA, connect, tag, inbox, gA, gB, aAgent, bAgent, bOther, bQuiet, active, audits, stateDir, setChain: (c) => { chainState = c; }, chainNow: () => chainState, syncs, revoked, revokedIn, gate,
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

test("a peer's message whose file landed but whose `done` append failed stays delivered on the resend after its recipient retired: the disk is asked before the rights, and nothing is written again", async (t) => {
  let failDone = true;
  const fsx = new Proxy(fs, { get: (o, k) => (k === "writeSync" ? (fd, buf, ...r) => {
    if (failDone && String(buf).includes('"k":"done"')) { failDone = false; throw Object.assign(new Error("EIO"), { code: "EIO" }); }
    return o.writeSync(fd, buf, ...r);
  } : o[k]) });
  const P = await pair(t, { fsx });
  await P.sendGrant();
  const m = P.msg({ grant_digest: P.digestOf() });
  const first = await P.sendMsg(m);
  assert.deepEqual([first.status, first.reason], ["retry", "outcome_unknown"], "the done append failed: unknown to the sender");
  assert.equal(P.inbox().length, 1, "its file landed");
  P.active.delete(P.bAgent);
  const again = await P.sendMsg(m);
  assert.equal(again.status, "delivered");
  assert.equal(P.inbox().length, 1, "one copy");
});

test("a peer's retry of a delivered id with other text is refused bad_form, never answered delivered; the original resend still is, and the inbox holds the original only", async (t) => {
  const P = await pair(t);
  await P.sendGrant();
  const m = P.msg({ grant_digest: P.digestOf() });
  assert.equal((await P.sendMsg(m)).status, "delivered");
  const changed = await P.sendMsg({ ...m, text: "other text, same id" });
  assert.deepEqual([changed.status, changed.reason], ["refused", "bad_form"]);
  assert.equal((await P.sendMsg(m)).status, "delivered", "the message itself");
  assert.deepEqual(P.inbox().map((x) => x.body), [m.text]);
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

test("a peer revoked by a re-read that lands while its frame's check is under way is refused: the check runs again against the new chain (msg refused host_revoked, nothing written; a grant frame changes nothing)", async (t) => {
  const P = await pair(t);
  await P.sendGrant();
  assert.equal((await P.sendMsg(P.msg({ grant_digest: P.digestOf() }))).status, "delivered");
  const race = async (send) => {
    let release;
    P.gate.wait = new Promise((r) => { release = r; });
    const entered = new Promise((r) => { P.gate.enter = r; });
    const out = send();
    await entered;
    P.gate.enter = () => {};
    const next = { ...P.chainNow() };
    P.revokedIn.set(next, new Set([P.A.cert.hash]));
    P.setChain(next); // (the re-read: the old chain still passes the check under way, the new one revokes the peer)
    release();
    return out;
  };
  const r = await race(() => P.sendMsg(P.msg({ grant_digest: P.digestOf() })));
  assert.deepEqual([r.status, r.reason], ["refused", "host_revoked"]);
  assert.equal(P.inbox().length, 1, "nothing more written");
  // (a grant frame in the same race)
  const before = P.audits.filter((a) => a.peer_session?.refused === "host_revoked" && a.peer_session.op === "grant").length;
  const chain1 = P.chainNow();
  P.revokedIn.delete(chain1); P.setChain({ ...chain1 }); // (un-revoked again, for the next race to revoke)
  await race(async () => writeFrame(P.sa, { v: 1, op: "grant", grant: b64(P.F.grant(P.A, [{ agent: P.aAgent, broker: ["messages"], tags: [P.tag] }], { gen: 2 }).bytes) }));
  assert.ok(await until(() => P.audits.filter((a) => a.peer_session?.refused === "host_revoked" && a.peer_session.op === "grant").length > before));
  assert.equal(P.held().gen, 1, "the grant frame changed nothing");
});

test("bounds follow the worst case, not a typical one: a grant frame up to FRAME_MAX is sent and reassembled; the rate counts frames, not parts; a 40 KiB text of backslashes is refused limit (a receipt, not a closed session); a text within BODY_MAX whose JSON escapes put the stored record over INBOX_MAX is refused limit and nothing is written", async (t) => {
  // (pure: a grant frame of about 1.17 MB, as a verified grant of 879,571 bytes makes, through the writer and the reader)
  const big = { v: 1, op: "grant", grant: "A".repeat(1_172_762) };
  const parts = [];
  writeFrame({ closed: false, sink: { write: (b) => parts.push(b) }, cipher: { send: { encrypt: (_a, p) => p } } }, big);
  const r = frameReader();
  let got = null;
  for (const p of parts) got = r.push(p) ?? got;
  assert.deepEqual(got, big);
  assert.throws(() => frameReader().push(new Uint8Array([1, 1, 2, 3])), (e) => e.code === "bad_form", "a part before the last must be a full CHUNK");
  // (an empty continuation part, over and over, would grow a frame's parts without ever reaching FRAME_MAX: refused at once)
  const rz = frameReader();
  assert.throws(() => rz.push(new Uint8Array([1])), (e) => e.code === "bad_form", "an empty part before the last");
  // (live)
  const P = await pair(t);
  await P.sendGrant();
  const d = P.digestOf();
  const bs = await P.sendMsg(P.msg({ grant_digest: d, text: "\\".repeat(40 * 1024) }));
  assert.deepEqual([bs.status, bs.reason], ["refused", "limit"]);
  const ctl = await P.sendMsg(P.msg({ grant_digest: d, text: "\u0001".repeat(11_000) }));
  assert.deepEqual([ctl.status, ctl.reason], ["refused", "limit"]);
  const worst = await P.sendMsg(P.msg({ grant_digest: d, text: "\u0001".repeat(MESSAGE_TEXT_MAX) }));
  assert.deepEqual([worst.status, worst.reason], ["refused", "limit"], "the worst-case envelope still gets a receipt");
  // (near the worst case and still checked on its merits: a 32 KiB control text to an agent not opted in is refused
  //  not_granted, not limit; an envelope just over ENV_MAX gets refused limit as a receipt)
  const quiet = await P.sendMsg(P.msg({ to_agent: P.bQuiet, grant_digest: d, text: "\u0001".repeat(MESSAGE_TEXT_MAX) }));
  assert.deepEqual([quiet.status, quiet.reason], ["refused", "not_granted"]);
  const overId = newId(), nr = P.got.filter((f) => f.op === "receipt").length;
  writeFrame(P.sa, { v: 1, op: "msg", id: overId, env: "A".repeat(ENV_MAX + 1) });
  assert.ok(await until(() => P.got.filter((f) => f.op === "receipt").length > nr));
  const over = P.got.filter((f) => f.op === "receipt").at(-1);
  assert.deepEqual([over.id, over.status, over.reason], [overId, "refused", "limit"]);
  assert.equal(P.sa.closed, false);
  assert.equal(P.inbox().length, 0, "nothing written");
  // (the rate: FRAMES_PER_MIN - 1 one-part frames, then one frame of two parts: still open, and answered)
  const Q = await pair(t);
  const rcpt = { v: 1, op: "receipt", id: newId(), status: "delivered" };
  for (let i = 0; i < FRAMES_PER_MIN - 2; i++) { writeFrame(Q.sa, rcpt); if (i % 8 === 7) await new Promise((res) => setTimeout(res, 15)); }
  const id = newId();
  writeFrame(Q.sa, { v: 1, op: "msg", id, env: "A".repeat(CHUNK + 100) });
  assert.ok(await until(() => Q.got.some((f) => f.op === "receipt" && f.id === id)), "the two-part frame is handled");
  assert.equal(Q.sa.closed, false, "and the session is open");
});

test("a resend of an id whose earlier attempt failed after its pending record is finished, not refused as a replay: delivered, one inbox copy", async (t) => {
  const P = await pair(t);
  await P.sendGrant();
  const L = P.PM.ledger, deliver = L.deliver.bind(L);
  // (the first attempt: pending recorded, then a failure, e.g. appending `done`)
  L.deliver = (x) => { L.deliver = deliver; L.entries.set(`${x.from_host}/${x.id}`, { state: "pending", ...x, seq: Date.now() }); throw new Error("the done record failed"); };
  const m = P.msg({ grant_digest: P.digestOf() });
  const r1 = await P.sendMsg(m);
  assert.deepEqual([r1.status, r1.reason], ["retry", "outcome_unknown"]);
  const r2 = await P.sendMsg(m);
  assert.equal(r2.status, "delivered");
  assert.equal(P.inbox().length, 1);
});

test("the delivery ledger finishes what a crash left, at most one copy and never none: the start only confirms what landed, and a file that never landed is written by its sender's next attempt; one that landed or was refused isn't written again; a seq another writer took, an unreadable file there, or a seq marked delivered with no file (another message's acknowledgment proves nothing) costs the next seq; a collision retry already written at its recorded seq isn't written again; expired entries are dropped; half-written temporaries are removed", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "fleet-ledger-"));
  const pdir = join(stateDir, "peer");
  mkdirSync(join(pdir, "tmp"), { recursive: true });
  writeFileSync(join(pdir, "tmp", "half.json"), "{\"seq\":");
  const host = newId(), agent = newId();
  const m = (body) => ({ at: "2026-12-01T00:00:00.000Z", thread: "peer:x:y", body, from: { kind: "agent", name: "a@b" } });
  const now = Date.now();
  const delivered = new Set();
  const P = (seq, body, extra = {}) => ({ k: "pending", from_host: host, id: newId(), agent, seq, not_after_ms: now + 60_000, m: m(body), ...extra });
  const A = P(1100, "never landed"), B = P(1200, "landed"), C = P(1300, "refused"), D = P(1400, "seq acked by another"), E = P(1500, "expired", { not_after_ms: now - 1 });
  const F = P(1600, "taken seq"), G = P(1700, "unreadable there"), H = P(1800, "collision retry");
  const H2 = { ...H, seq: 1801 }; // (the retry's seq, recorded before its write)
  const inbox = join(stateDir, "inbox", agent);
  mkdirSync(join(inbox, "refused"), { recursive: true });
  const put = (seq, body, dir = inbox) => writeFileSync(join(dir, `${seq}.json`), JSON.stringify({ seq, ...m(body) }));
  put(1200, "landed");
  put(1300, "refused", join(inbox, "refused"));
  delivered.add(1400); // (another message took 1400 and was acknowledged before the restart)
  put(1600, "another writer's message");
  writeFileSync(join(inbox, "1700.json"), "");
  put(1800, "another writer at 1800"); put(1801, "collision retry");
  writeFileSync(join(pdir, "delivered.jsonl"), [A, B, C, D, E, F, G, H, H2].map((l) => JSON.stringify(l)).join("\n") + "\n{\"torn");
  const L = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: (_a, s) => delivered.has(s) }, now: () => now });
  // (the start only confirms: B landed, C was refused, H's retry landed; the rest are written by their senders' next
  //  attempts, through deliver, which comes after the rights)
  assert.deepEqual([A, B, C, D, F, G, H].map((e) => L.state(host, e.id)), ["pending", "done", "done", "pending", "pending", "pending", "done"]);
  assert.equal(readdirSync(inbox).filter((x) => x.endsWith(".json")).length, 5, "nothing written by the start (1200, 1600, 1700, 1800, 1801)");
  for (const e of [A, D, F, G]) L.deliver({ from_host: host, id: e.id, agent, not_after_ms: e.not_after_ms, m: e.m });
  const body = (seq) => JSON.parse(readFileSync(join(inbox, `${seq}.json`), "utf8")).body;
  assert.equal(body(1100), "never landed", "written at its own seq");
  assert.equal(body(1401), "seq acked by another", "not lost: at the next seq");
  assert.equal(body(1600), "another writer's message", "another writer's file is never overwritten");
  assert.equal(body(1601), "taken seq");
  assert.equal(readFileSync(join(inbox, "1700.json"), "utf8"), "", "an unreadable file is never overwritten");
  assert.equal(body(1701), "unreadable there");
  assert.equal(body(1801), "collision retry");
  assert.equal(readdirSync(inbox).filter((x) => x.endsWith(".json")).sort().join(), "1100.json,1200.json,1401.json,1600.json,1601.json,1700.json,1701.json,1800.json,1801.json",
    "nothing else written (1200 landed, 1300 refused, 1500 expired, 1801 not written again at 1802)");
  for (const e of [A, B, C, D, F, G, H]) assert.equal(L.state(host, e.id), "done");
  assert.equal(L.state(host, E.id), null, "the expired entry is gone");
  assert.deepEqual(readdirSync(join(pdir, "tmp")), [], "temporaries removed");
  // (a seq another writer holds is skipped, never overwritten)
  writeFileSync(join(inbox, `${now}.json`), "{}");
  const seq = L.deliver({ from_host: host, id: newId(), agent, not_after_ms: now + 60_000, m: m("next") });
  assert.equal(seq, now + 1);
  assert.equal(readFileSync(join(inbox, `${now}.json`), "utf8"), "{}");
  // (reopened: the same state, nothing written twice)
  const L2 = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: (_a, s) => delivered.has(s) }, now: () => now });
  assert.equal(L2.state(host, A.id), "done");
  assert.equal(readdirSync(inbox).filter((x) => x.endsWith(".json")).length, 11);
  // (a record over INBOX_MAX once escaped is refused, before anything is recorded)
  assert.throws(() => L2.deliver({ from_host: host, id: newId(), agent, not_after_ms: now + 60_000, m: m("\u0001".repeat(11_000)) }), (e) => e.code === "limit");
  rmSync(stateDir, { recursive: true, force: true });
});

/** fs, except as `hook` says: hook(op, args) runs before each call and may throw or act. */
const hookedFs = (hook) => new Proxy(fs, { get: (o, k) => (typeof o[k] === "function" ? (...a) => { hook(k, a); return o[k](...a); } : o[k]) });

test("the ledger's live writes keep its promises: a retry seq after a collision is recorded before its write (a crash before done, then the colliding file gone, writes no second copy); a writer racing between the check and the write is never overwritten; a resend of an id whose done record failed is finished at its seq, one copy; a record a few bytes under INBOX_MAX at seq 0 but over it at a real seq is refused", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "fleet-ledger-live-"));
  const pdir = join(stateDir, "peer");
  const host = newId(), agent = newId(), inbox = join(stateDir, "inbox", agent);
  const now = 5_000_000;
  const m = (body, at = "2026-12-01T00:00:00.000Z") => ({ at, thread: "peer:x:y", body, from: { kind: "agent", name: "a@b" } });
  const files = () => readdirSync(inbox).filter((x) => x.endsWith(".json")).sort();
  let failDone = 0, failDirSync = 0, race = null;
  const fsx = hookedFs((k, a) => {
    if (k === "writeSync" && failDone > 0 && String(a[1]).includes('"k":"done"')) { failDone--; throw new Error("the done record failed"); }
    if (k === "openSync" && failDirSync > 0 && a[0] === inbox && (a[1] & fs.constants.O_DIRECTORY)) { failDirSync--; throw new Error("the inbox directory fsync failed"); }
    if (k === "linkSync" && race) { const r = race; race = null; r(a[1]); }
  });
  mkdirSync(inbox, { recursive: true });
  // (a collision at `now`, the retry at now + 1 written, done failing: then the colliding file goes, with no turn mark)
  writeFileSync(join(inbox, `${now}.json`), JSON.stringify({ seq: now, ...m("someone else") }));
  const L = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: () => false }, now: () => now, fsx });
  failDone = 1;
  const id1 = newId();
  assert.throws(() => L.deliver({ from_host: host, id: id1, agent, not_after_ms: now + 60_000, m: m("after a collision") }), /done record failed/);
  rmSync(join(inbox, `${now}.json`));
  const L2 = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: () => false }, now: () => now, fsx });
  assert.equal(L2.state(host, id1), "done");
  assert.deepEqual(files(), [`${now + 1}.json`], "one copy, at the recorded seq");
  // (a writer racing in between the check and the write)
  let raced = null;
  race = (target) => { raced = target; writeFileSync(target, JSON.stringify({ seq: 0, ...m("the racing writer") })); };
  const id2 = newId();
  const seq2 = L2.deliver({ from_host: host, id: id2, agent, not_after_ms: now + 60_000, m: m("raced") });
  assert.equal(JSON.parse(readFileSync(raced, "utf8")).body, "the racing writer", "never overwritten");
  assert.notEqual(join(inbox, `${seq2}.json`), raced);
  assert.equal(JSON.parse(readFileSync(join(inbox, `${seq2}.json`), "utf8")).body, "raced");
  // (a resend after a failure past the link (the directory's fsync), the ledger not torn: finished with its own
  //  message at its seq)
  failDirSync = 1;
  const id3 = newId();
  assert.throws(() => L2.deliver({ from_host: host, id: id3, agent, not_after_ms: now + 60_000, m: m("resent", "2026-12-01T00:00:01.000Z") }));
  const n3 = files().length;
  const seq3 = L2.deliver({ from_host: host, id: id3, agent, not_after_ms: now + 60_000, m: m("resent", "2026-12-01T00:00:09.000Z") });
  assert.equal(files().length, n3, "no second copy");
  assert.equal(L2.state(host, id3), "done");
  assert.equal(JSON.parse(readFileSync(join(inbox, `${seq3}.json`), "utf8")).at, "2026-12-01T00:00:01.000Z", "the first attempt's message");
  // (a record within a few bytes of INBOX_MAX at seq 0: over it at any real seq, so refused)
  const base = Buffer.byteLength(JSON.stringify({ seq: 0, ...m("") }));
  const room = INBOX_MAX - 3 - base, k = Math.floor(room / 6);
  const edge = m("\u0001".repeat(k) + "a".repeat(room - 6 * k));
  assert.equal(Buffer.byteLength(JSON.stringify({ seq: 0, ...edge })), INBOX_MAX - 3);
  assert.throws(() => L2.deliver({ from_host: host, id: newId(), agent, not_after_ms: now + 60_000, m: edge }), (e) => e.code === "limit");
  rmSync(stateDir, { recursive: true, force: true });
});

/** fs with some calls replaced: over[name](original, ...args). */
const overFs = (over) => new Proxy(fs, { get: (o, k) => (typeof o[k] === "function" ? (over[k] ? (...a) => over[k](o[k].bind(o), ...a) : o[k].bind(o)) : o[k]) });

test("the ledger's records and files are whole and durable: a short write continues until every byte is written (the inbox file and the journal both), a write of nothing fails before anything is linked or marked done, and the inbox directory is fsynced after the link and before done is recorded", () => {
  const stateDir = mkdtempSync(join(tmpdir(), "fleet-ledger-dur-"));
  const pdir = join(stateDir, "peer");
  const host = newId(), agent = newId(), inbox = join(stateDir, "inbox", agent);
  const now = 6_000_000;
  const m = (body) => ({ at: "2026-12-01T00:00:00.000Z", thread: "peer:x:y", body, from: { kind: "agent", name: "a@b" } });
  let short = 0, zero = false;
  const events = [], dirs = new Map();
  const fsx = overFs({
    // (a short write: at most 8 bytes of what was asked, `short` times; or nothing at all)
    writeSync: (orig, fd, buf, off = 0, len = buf.length - off) => {
      if (zero) return 0;
      if (off === 0 && String(buf).includes('"k":"done"')) events.push("done");
      if (short > 0) { short--; return orig(fd, buf, off, Math.min(8, len)); }
      return orig(fd, buf, off, len);
    },
    openSync: (orig, p, ...r) => { const fd = orig(p, ...r); dirs.set(fd, p); return fd; },
    fsyncSync: (orig, fd) => { events.push(`fsync:${dirs.get(fd)}`); return orig(fd); },
    linkSync: (orig, a, b) => { events.push(`link:${b}`); return orig(a, b); },
  });
  const L = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: () => false }, now: () => now, fsx });
  // (short writes on the pending record and on the inbox file: both whole)
  short = 1000;
  const id = newId();
  const seq = L.deliver({ from_host: host, id, agent, not_after_ms: now + 60_000, m: m("the lattice run finished") });
  short = 0;
  assert.equal(JSON.parse(readFileSync(join(inbox, `${seq}.json`), "utf8")).body, "the lattice run finished", "the inbox file is whole");
  const L2 = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: () => false }, now: () => now });
  assert.equal(L2.state(host, id), "done", "the journal's records are whole");
  // (the order: link, then the inbox directory fsynced, then done)
  const link = events.findIndex((e) => e.startsWith("link:"));
  const dsync = events.findIndex((e, i) => i > link && e === `fsync:${inbox}`);
  const done = events.findIndex((e, i) => i > link && e === "done");
  assert.ok(link >= 0 && dsync > link && done > dsync, `link, directory fsync, done: ${events.slice(link).join(" ")}`);
  // (the journal's own name is made durable after its first record)
  const j1 = events.indexOf(`fsync:${join(pdir, "delivered.jsonl")}`);
  assert.ok(j1 >= 0 && events.indexOf(`fsync:${pdir}`, j1) > j1, "the ledger directory fsynced after the journal's first record");
  // (a write of nothing: refused before any link, and nothing is marked done)
  zero = true;
  const id2 = newId(), before = readdirSync(inbox).length;
  assert.throws(() => L.deliver({ from_host: host, id: id2, agent, not_after_ms: now + 60_000, m: m("never half") }));
  zero = false;
  assert.equal(readdirSync(inbox).length, before, "nothing linked");
  assert.notEqual(L.state(host, id2), "done");
  rmSync(stateDir, { recursive: true, force: true });
});

test("two messages are two even when identical: distinct ids with the same content in the same millisecond each get a file (live, and after a crash between the first file and its done); a collision retry whose pending record failed is recorded before its write on the resend", () => {
  const stateDir = mkdtempSync(join(tmpdir(), "fleet-ledger-own-"));
  const pdir = join(stateDir, "peer");
  const host = newId(), agent = newId(), inbox = join(stateDir, "inbox", agent);
  const now = 7_000_000;
  const m = (body) => ({ at: "2026-12-01T00:00:00.000Z", thread: "peer:x:y", body, from: { kind: "agent", name: "a@b" } });
  const files = () => readdirSync(inbox).filter((x) => x.endsWith(".json")).sort();
  // (live)
  const L = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: () => false }, now: () => now });
  const a = newId(), b = newId();
  const sa = L.deliver({ from_host: host, id: a, agent, not_after_ms: now + 60_000, m: m("same text") });
  const sb = L.deliver({ from_host: host, id: b, agent, not_after_ms: now + 60_000, m: m("same text") });
  assert.deepEqual([sa, sb], [now, now + 1]);
  assert.deepEqual(files(), [`${now}.json`, `${now + 1}.json`], "two files");
  // (after a crash: c's file landed at s, no done; d, identical, recorded at s too)
  const s = now + 100, c = newId(), d = newId();
  const P = (id, seq) => JSON.stringify({ k: "pending", from_host: host, id, agent, seq, not_after_ms: now + 60_000, m: m("same again") });
  fs.appendFileSync(join(pdir, "delivered.jsonl"), P(c, s) + "\n" + P(d, s) + "\n");
  writeFileSync(join(inbox, `${s}.json`), JSON.stringify({ seq: s, ...m("same again") }));
  const L2 = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: () => false }, now: () => now });
  // (the start confirms c, whose file is there; d is written only by its sender's next attempt, through deliver)
  assert.deepEqual([L2.state(host, c), L2.state(host, d)], ["done", "pending"]);
  assert.equal(L2.deliver({ from_host: host, id: d, agent, not_after_ms: now + 60_000, m: m("same again") }), s + 1);
  assert.deepEqual([L2.state(host, c), L2.state(host, d)], ["done", "done"]);
  assert.ok(files().includes(`${s}.json`) && files().includes(`${s + 1}.json`), "c at its seq, d at the next");
  assert.equal(files().length, 4);
  // (a collision retry whose pending record fails: the resend records it before writing)
  let failNext = false;
  const fsx = overFs({ writeSync: (orig, fd, buf, off = 0, len = buf.length - off) => {
    if (failNext && off === 0 && String(buf).includes(`"seq":${now + 201}`)) { failNext = false; throw new Error("the pending record failed"); }
    return orig(fd, buf, off, len);
  } });
  const L3 = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: () => false }, now: () => now + 200, fsx });
  writeFileSync(join(inbox, `${now + 200}.json`), JSON.stringify({ seq: now + 200, ...m("another writer") }));
  const e = newId();
  failNext = true;
  assert.throws(() => L3.deliver({ from_host: host, id: e, agent, not_after_ms: now + 60_000, m: m("retried") }), /pending record failed/);
  assert.ok(!files().includes(`${now + 201}.json`), "nothing written at the unrecorded seq");
  assert.equal(L3.deliver({ from_host: host, id: e, agent, not_after_ms: now + 60_000, m: m("retried") }), now + 201);
  const journal = readFileSync(join(pdir, "delivered.jsonl"), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  assert.ok(journal.some((r) => r.k === "pending" && r.id === e && r.seq === now + 201), "the seq it was written at is recorded");
  rmSync(stateDir, { recursive: true, force: true });
});

test("a journal append that fails after part of its record reached the file leaves the ledger torn: nothing is appended after the fragment; the next deliver reloads (the fragment dropped, the pending message finished), so the retry, a reopen and a later resend all see one file and a durable done", () => {
  const stateDir = mkdtempSync(join(tmpdir(), "fleet-ledger-torn-"));
  const pdir = join(stateDir, "peer");
  const host = newId(), agent = newId(), inbox = join(stateDir, "inbox", agent);
  let now = 8_000_000;
  const m = (body) => ({ at: "2026-12-01T00:00:00.000Z", thread: "peer:x:y", body, from: { kind: "agent", name: "a@b" } });
  const files = () => readdirSync(inbox).filter((x) => x.endsWith(".json"));
  let tear = 0; // (1: the next journal record gets 8 bytes, then a write of nothing)
  const fsx = overFs({ writeSync: (orig, fd, buf, off = 0, len = buf.length - off) => {
    if (tear === 1 && off === 0 && String(buf).includes('"k":"pending"')) { tear = 2; return orig(fd, buf, 0, 8); }
    if (tear === 2) { tear = 0; return 0; }
    return orig(fd, buf, off, len);
  } });
  const L = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: () => false }, now: () => now, fsx });
  const id = newId();
  tear = 1;
  assert.throws(() => L.deliver({ from_host: host, id, agent, not_after_ms: now + 600_000, m: m("once") }));
  // (the retry on the same ledger: reloaded first, then delivered)
  const seq = L.deliver({ from_host: host, id, agent, not_after_ms: now + 600_000, m: m("once") });
  assert.equal(L.state(host, id), "done");
  const lines = readFileSync(join(pdir, "delivered.jsonl"), "utf8").split("\n").filter(Boolean);
  for (const l of lines) JSON.parse(l); // (every line whole: no record after a fragment)
  // (reopened, then resent later: still one file, still done)
  now += 1000;
  const L2 = new DeliveryLedger(pdir, { stateDir, marks: { isDelivered: () => false }, now: () => now });
  assert.equal(L2.state(host, id), "done");
  assert.equal(L2.deliver({ from_host: host, id, agent, not_after_ms: now + 600_000, m: m("once") }), seq);
  assert.deepEqual(files(), [`${seq}.json`]);
  rmSync(stateDir, { recursive: true, force: true });
});

test("in user mode (startHostListener): an agent's sends are answered only once the start has succeeded; a start that fails (an invalid listen address, or the single-writer lock held) leaves them unavailable", async (t) => {
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const F = await fleetOf();
  const me = await F.mkHost();
  const dir = mkdtempSync(join(tmpdir(), "fleet-peermsg-um-sends-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const x = { pin: { aud: AUD, fleet: F.fleet }, cert: me.cert, certBytes: me.bytes, keys: { enc: me.encKey }, store: { grants: { currentBytes: () => null, highwater: { gen: 0 } } },
    sync: { snapshot: () => F.chain, sync: async () => ({ status: "current" }) } };
  const start = (hub, listen) => startHostListener(x, { s: dir, agents: new UserAgents(join(dir, "run")), hub, uid: process.getuid(), out: () => {}, listenOverride: listen, ephemeral: true });
  const bad = makeHub();
  await assert.rejects(start(bad, ["not an address"]));
  assert.equal(bad.agentSend ?? null, null, "an invalid listen address: no sends");
  const hub = makeHub();
  const L = await start(hub, ["127.0.0.1:0"]);
  t.after(() => L.close());
  assert.equal(typeof hub.agentSend?.send, "function", "a start that succeeded answers sends");
  const second = makeHub();
  await assert.rejects(start(second, ["127.0.0.1:0"]));
  assert.equal(second.agentSend ?? null, null, "the lock held by another start: no sends");
});

test("in user mode (startHostListener): a startup failure while building the message handler holds nothing, so a second start in the same process succeeds; and the ledger sees turn acknowledgments written after it was built", async (t) => {
  const { startHostListener, UserAgents, TurnMarks, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const F = await fleetOf();
  const me = await F.mkHost();
  const dir = mkdtempSync(join(tmpdir(), "fleet-peermsg-um-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const x = { pin: { aud: AUD, fleet: F.fleet }, cert: me.cert, certBytes: me.bytes, keys: { enc: me.encKey }, store: { grants: { currentBytes: () => null, highwater: { gen: 0 } } },
    sync: { snapshot: () => F.chain, sync: async () => ({ status: "current" }) } };
  const start = (hub) => startHostListener(x, { s: dir, agents: new UserAgents(join(dir, "run")), hub, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
  // (a regular file where the peer state directory goes: the first start fails)
  writeFileSync(join(dir, "peer"), "not a directory");
  await assert.rejects(start(makeHub())); // (the user mode's own hub: the listener also serves its streams sessions)
  rmSync(join(dir, "peer"));
  const hub = makeHub();
  const L = await start(hub);
  t.after(() => L.close());
  // (an ack the turn runner records after the ledger exists, through its own TurnMarks)
  const agent = newId(), seq = 9_000_000;
  const marks = hub.peerMessages.ledger.marks;
  assert.equal(marks.isDelivered(agent, seq), false);
  new TurnMarks(join(dir, "turns")).deliveredMark(agent, seq);
  assert.equal(marks.isDelivered(agent, seq), true, "seen without a restart");
});
