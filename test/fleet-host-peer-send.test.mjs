// Host to host end to end, in user mode (startHostListener on both hosts): host A only dials out (listen: []), finds
// host B through its peers.json, and its sender carries an agent's message from A's outbox into the inbox of an agent
// on B. Then A's dialed session is rechecked and closed once B's certificate no longer verifies against A's chain, and
// a dial after A's close publishes nothing.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { b64, newId, keyFromSeed, seal, applyChainEntry as apply, hostFingerprint, verifyHostCert } from "../lib/fleet/index.mjs";
import { x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { PEERS_FILE } from "../lib/fleet/host/peer-resolve.mjs";
import { agentEndpoints, socketPath } from "../lib/fleet/host/agent-endpoint.mjs";
import { callTool } from "../lib/fleet/host/agent-mcp.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const AUD = "https://dev.sagebrush.space";
let n = 200;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++ % 250));
const until = async (f, ms = 8000) => { const t0 = Date.now(); while (!(await f())) { if (Date.now() - t0 > ms) return false; await new Promise((r) => setTimeout(r, 20)); } return true; };
const config = () => ({
  files: { rw: [], ro: [] }, network: { mode: "none", allow: [], lan_allow: [] }, programs: "run", mcp_allow: null, gpu: false,
  resources: { memory_max_mb: 1024, tasks_max: 1024, cpu_weight: 100, cpu_quota_pct: null, io_weight: 100, disk_gb: 10, nofile: 65536 },
  wakes: [], turns: { per_day: 10, wall_s: 7200 },
});

/** A fleet (one native device, its chain) and hosts in it. */
async function fleetOf() {
  const fleet = newId(), ctx = { aud: AUD, fleet };
  const N = await key(), nId = newId(), rec = await key();
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const chain = (await apply(null, seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N), ctx)).state;
  const mkHost = async () => {
    const host = newId(), H = await key(), encKey = x25519Generate();
    const fp = await hostFingerprint(host, H.raw, encKey.raw);
    const bytes = await seal("sb.host-cert.v1", sN, { fleet, aud: AUD, chain_seq: 0, host, sign_key: b64(H.raw), enc_key: b64(encKey.raw), fingerprint: b64(fp), name: "box", at_ms: 1 }, N);
    return { host, H, encKey, bytes, cert: await verifyHostCert(bytes, { aud: AUD, fleet, chain }) };
  };
  const grant = async (h, agents) => {
    const now = Date.now();
    const tags = [...new Set(agents.flatMap((a) => a.tags))];
    const body = { fleet, aud: AUD, host: h.host, gen: 1, cert: h.cert.hash, chain_seq: 0, at_ms: now - 1000, not_before_ms: now - 1000, not_after_ms: now + 3_600_000, auth_time_ms: now - 1000,
      agents: agents.map((a, i) => ({ agent: a.agent, name: `w${i}`, client: "claude", root: false, tags: a.tags, workspace: [{ path: "/Course", access: "write" }], broker: a.broker, spend_cap_cents: 0, config_schema: 1, config: config() })),
      tags: tags.map((t, i) => ({ tag: t, name: `t${i}` })), subscriptions: [], offline: { revocation_check_s: 900, horizon_s: 3600 } };
    return { bytes: await seal("sb.host-grant.v1", sN, body, N), body };
  };
  return { fleet, chain, mkHost, grant };
}

/** One host in user mode: its state dir, hub and listener. */
async function hostOn(t, F, h, g, { listen, active = [], chain = () => F.chain }) {
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const dir = tmpDir("sb-peersend-");
  const agents = new UserAgents(join(dir, "run"));
  for (const a of active) agents.set(a, { active: true });
  const x = { pin: { aud: AUD, fleet: F.fleet }, cert: h.cert, certBytes: h.bytes, keys: { enc: h.encKey, sign: h.H },
    store: { grants: { currentBytes: () => g.bytes, highwater: { gen: g.body.gen } } }, sync: { snapshot: chain, sync: async () => ({ status: "current" }) } };
  const hub = makeHub();
  const stop = Object.assign(async () => {}, { reread: async () => ({ status: "current" }) });
  const events = [];
  // (the agents' endpoints, as the user-mode host makes them: answered by this hub, closed by its retirements)
  const endpoints = agentEndpoints({ stateDir: dir, api: () => hub.agentSend ?? null });
  t.after(() => endpoints.closeAll());
  const L = await startHostListener(x, { s: dir, agents, stop, hub, uid: process.getuid(), out: (e) => events.push(e), listenOverride: listen, ephemeral: true, endpoints });
  t.after(() => L.close());
  return { dir, hub, L, events, agents, endpoints };
}

test("a dial-only host (listen: []) finds a peer through peers.json and its sender delivers an agent's message into the peer's inbox; its dialed session closes at the recheck once the peer's certificate fails; a dial after close publishes nothing", async (t) => {
  const F = await fleetOf();
  const A = await F.mkHost(), B = await F.mkHost();
  const tag = newId(), aAgent = newId(), bAgent = newId();
  const gA = await F.grant(A, [{ agent: aAgent, broker: ["messages"], tags: [tag] }]);
  const gB = await F.grant(B, [{ agent: bAgent, broker: ["messages"], tags: [tag] }]);
  const hb = await hostOn(t, F, B, gB, { listen: ["127.0.0.1:0"], active: [bAgent] });
  let aChain = F.chain;
  const ha = await hostOn(t, F, A, gA, { listen: [], chain: () => aChain });
  assert.deepEqual(ha.L.addresses(), [], "A binds nothing");
  const url = `ws://127.0.0.1:${hb.L.addresses()[0].port}`;
  writeFileSync(join(ha.dir, PEERS_FILE), JSON.stringify({ v: 1, peers: { [B.host]: { cert: b64(B.bytes), urls: [url] } } }), { mode: 0o600 });

  const m = ha.hub.outbox.enqueue({ from_agent: aAgent, to_host: B.host, to_agent: bAgent, text: "the lattice run finished" });
  ha.hub.sender.kick(B.host);
  assert.ok(await until(() => ha.hub.outbox.outcome(m.id)?.status === "delivered"), `delivered (${JSON.stringify(ha.hub.outbox.outcome(m.id))}; ${JSON.stringify(ha.events.filter((e) => e.sender).slice(-4))})`);
  const inbox = join(hb.dir, "inbox", bAgent);
  const got = readdirSync(inbox).filter((x) => x.endsWith(".json")).map((x) => JSON.parse(readFileSync(join(inbox, x), "utf8")));
  assert.equal(got.length, 1);
  assert.equal(got[0].body, "the lattice run finished");
  assert.deepEqual(got[0].from, { kind: "agent", name: `${aAgent}@${A.host}` });
  const sa = ha.hub.peers.get(B.host);
  assert.ok(sa && sa.dialed, "A holds the session it dialed");

  // (B's certificate no longer verifies against A's chain (a chain of another genesis stands for a revocation): A's
  //  minute recheck closes the dialed session, 4001)
  aChain = (await fleetOf()).chain;
  await ha.L.recheck();
  assert.ok(await until(() => sa.closed), "closed at the recheck");
  assert.equal(ha.hub.peers.get(B.host), null);
  aChain = F.chain;

  // (after A's close: a dial completes its handshake but is never published, and the sender sends nothing)
  await ha.L.close();
  await assert.rejects(ha.hub.dial({ certBytes: B.bytes, url }), (e) => e?.name === "PeerUnreachable" || e?.code === "stale_generation");
  assert.equal(ha.hub.peers.get(B.host), null, "nothing published");
  const m2 = ha.hub.outbox.enqueue({ from_agent: aAgent, to_host: B.host, to_agent: bAgent, text: "after close" });
  ha.hub.sender.kick(B.host);
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(ha.hub.outbox.outcome(m2.id).status, "pending", "kept for the next start, not sent");
  assert.equal(existsSync(inbox) && readdirSync(inbox).filter((x) => x.endsWith(".json")).length, 1);
});

test("an agent's tools end to end: message_send over its endpoint reaches an agent on another host and one on its own host, message_status reads both delivered, and another agent's status is unknown; an agent no longer active is refused at its next call; a retired agent's endpoint is gone", async (t) => {
  const F = await fleetOf();
  const A = await F.mkHost(), B = await F.mkHost();
  const tag = newId(), aAgent = newId(), aPeer = newId(), bAgent = newId();
  const gA = await F.grant(A, [{ agent: aAgent, broker: ["messages"], tags: [tag] }, { agent: aPeer, broker: ["messages"], tags: [tag] }]);
  const gB = await F.grant(B, [{ agent: bAgent, broker: ["messages"], tags: [tag] }]);
  const hb = await hostOn(t, F, B, gB, { listen: ["127.0.0.1:0"], active: [bAgent] });
  const ha = await hostOn(t, F, A, gA, { listen: [], active: [aAgent, aPeer] });
  writeFileSync(join(ha.dir, PEERS_FILE), JSON.stringify({ v: 1, peers: { [B.host]: { cert: b64(B.bytes), urls: [`ws://127.0.0.1:${hb.L.addresses()[0].port}`] } } }), { mode: 0o600 });
  // (A's agent's endpoint, as the user-mode host makes it at the agent's start)
  await ha.endpoints.open(aAgent);
  const sock = socketPath(ha.dir, aAgent);
  const call = async (name, args) => { const r = await callTool(sock, name, args); assert.ok(!r.isError, r.content[0].text); return r.structuredContent; };
  const far = await call("message_send", { to: `${bAgent}@${B.host}`, text: "to the other host" });
  const near = await call("message_send", { to: aPeer, text: "to this host" });
  for (const id of [far.id, near.id]) assert.ok(await until(async () => (await call("message_status", { id })).status === "delivered"), `delivered (${id})`);
  const inboxOf = (dir, agent) => { const d = join(dir, "inbox", agent); return readdirSync(d).filter((x) => x.endsWith(".json")).map((x) => JSON.parse(readFileSync(join(d, x), "utf8"))); };
  assert.deepEqual(inboxOf(hb.dir, bAgent).map((m) => [m.body, m.from.name]), [["to the other host", `${aAgent}@${A.host}`]]);
  assert.deepEqual(inboxOf(ha.dir, aPeer).map((m) => [m.body, m.from.name]), [["to this host", `${aAgent}@${A.host}`]]);
  // (another agent's status read through this agent's endpoint: unknown)
  await ha.endpoints.open(aPeer);
  assert.deepEqual((await callTool(socketPath(ha.dir, aPeer), "message_status", { id: far.id })).structuredContent, { status: "unknown" });
  // (A's agent no longer active: the next call is refused)
  ha.agents.set(aAgent, { active: false });
  const refused = await callTool(sock, "message_send", { to: aPeer, text: "x" });
  assert.equal(refused.isError, true);
  assert.match(refused.content[0].text, /^refused: not_granted/);
  ha.agents.set(aAgent, { active: true });
  // (retired: its socket closed and unlinked; a stale client finds nothing)
  await ha.hub.retire(aAgent, "revoked");
  assert.equal(existsSync(sock), false);
  assert.match((await callTool(sock, "message_send", { to: aPeer, text: "x" })).content[0].text, /^refused: unavailable/);
});

test("a recipient retired here (fenced transferred, no browser slot) receives nothing: the sweep closes its endpoint, and a message to it, from this host or another, is refused not_granted with nothing in its inbox", async (t) => {
  const F = await fleetOf();
  const A = await F.mkHost(), B = await F.mkHost();
  const tag = newId(), sender = newId(), gone = newId(), far = newId();
  const gA = await F.grant(A, [{ agent: sender, broker: ["messages"], tags: [tag] }, { agent: gone, broker: ["messages"], tags: [tag] }]);
  const gB = await F.grant(B, [{ agent: far, broker: ["messages"], tags: [tag] }]);
  const ha = await hostOn(t, F, A, gA, { listen: ["127.0.0.1:0"], active: [sender, gone] });
  const hb = await hostOn(t, F, B, gB, { listen: [], active: [far] });
  writeFileSync(join(hb.dir, PEERS_FILE), JSON.stringify({ v: 1, peers: { [A.host]: { cert: b64(A.bytes), urls: [`ws://127.0.0.1:${ha.L.addresses()[0].port}`] } } }), { mode: 0o600 });
  await ha.endpoints.open(sender); await ha.endpoints.open(gone); await hb.endpoints.open(far);
  // (the recipient is transferred away: its fence, then the sweep)
  mkdirSync(join(ha.dir, "fence", "transferred"), { recursive: true, mode: 0o700 });
  writeFileSync(join(ha.dir, "fence", "transferred", gone), "", { mode: 0o600 });
  await ha.hub.sweep();
  assert.equal(ha.endpoints.has(gone), false, "its endpoint closed");
  assert.equal(existsSync(socketPath(ha.dir, gone)), false);
  assert.ok(ha.endpoints.has(sender), "another agent's stays");
  const call = async (h, agent, args) => { const r = await callTool(socketPath(h.dir, agent), "message_send", args); assert.ok(!r.isError, r.content[0].text); return r.structuredContent.id; };
  const near = await call(ha, sender, { to: gone, text: "same host" });
  const away = await call(hb, far, { to: `${gone}@${A.host}`, text: "from another host" });
  for (const [h, agent, id] of [[ha, sender, near], [hb, far, away]]) {
    assert.ok(await until(() => h.hub.outbox.outcome(id, agent)?.status === "refused"), `refused (${JSON.stringify(h.hub.outbox.outcome(id, agent))})`);
    assert.equal(h.hub.outbox.outcome(id, agent).reason, "not_granted");
  }
  const inbox = join(ha.dir, "inbox", gone);
  assert.equal(existsSync(inbox) ? readdirSync(inbox).filter((x) => x.endsWith(".json")).length : 0, 0, "nothing delivered");
});
