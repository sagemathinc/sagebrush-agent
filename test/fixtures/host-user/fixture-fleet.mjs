// The user-mode host's whole path against the shared fixtures' fleet (test/fixtures/fleet-fixtures.json), for the
// end-to-end row and the real-turn check (scripts/host-user-real-turn.mjs):
// - `host pair --user` (pair.mjs with userPairDeps) against a fake of the service's pairing contract that approves at
//   once, its certificate sealed by the fixtures' native device;
// - `host run --user` (hostRun with userDeps) against a fake fetch serving the fixtures' chain and a grant for this host
//   listing one claude agent, signed by that device;
// - the person's message to the agent (the inbox), its reply awaited, then SIGTERM's drain.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { b64, canonBytes, fleetFingerprint, hostFingerprint, keyFromSeed, newId, replayChain, seal, showFingerprint, unb64 } from "../../../lib/fleet/index.mjs";
import { parseChainTarget } from "../../../lib/fleet/core/chain-service.mjs";
import { grantReadBody } from "../../../lib/fleet/core/grant-service.mjs";
import { classify } from "../../../lib/fleet/host/identity.mjs";
import { pairCommand } from "../../../lib/fleet/host/pair.mjs";
import { hostRun } from "../../../lib/fleet/host/host-main.mjs";
import { sendLocal, userDeps, userPairDeps } from "../../../lib/fleet/host/user-mode.mjs";

const F = JSON.parse(readFileSync(new URL("../fleet-fixtures.json", import.meta.url), "utf8"));
const enc = (s) => new TextEncoder().encode(s);
export const AUD = F.aud, FLEET = F.ids.fleet;
const ENTRIES = F.objects.chain.map(enc);
const N = keyFromSeed(Buffer.from(F.keys["device-native"].seed, "hex"));
const NATIVE = { kind: "device", id: F.ids.device_native, alg: "ed25519", key: N.key };
// (config_schema 1, whole: none of it is enforced in user mode, where the agent runs with the user's own rights)
const CONFIG = { files: { rw: [], ro: [] }, network: { mode: "full", allow: [], lan_allow: [] }, programs: "run", mcp_allow: null, gpu: false,
  resources: { memory_max_mb: 1024, tasks_max: 1024, cpu_weight: 100, cpu_quota_pct: null, io_weight: 100, disk_gb: 10, nofile: 65536 },
  wakes: [], turns: { per_day: 10, wall_s: 7200 } };
export const until = async (f, ms = 20_000) => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => { setTimeout(r, 25); }); } };
const page = (target) => canonBytes({ entries: ENTRIES.slice(parseChainTarget(target) + 1).map((e) => Buffer.from(e).toString("utf8")), head: ENTRIES.length - 1 });

/** The service's pairing contract, approving at once (the app's approval: a certificate sealed by the native device). */
function pairService() {
  const s = { host: null, pairing: newId() };
  s.pair = async (origin, body) => {
    s.host = JSON.parse(Buffer.from(body).toString("utf8"));
    return { status: 200, json: { pairing: s.pairing, code: "abcdefgh", expires_at_ms: Date.now() + 600_000 } };
  };
  s.result = async () => {
    const chain = await replayChain(ENTRIES, { aud: AUD, fleet: FLEET });
    const b = s.host;
    const body = { fleet: FLEET, aud: AUD, chain_seq: chain.seq, host: b.host, sign_key: b.sign_key, enc_key: b.enc_key,
      fingerprint: b64(await hostFingerprint(b.host, unb64(b.sign_key, 32), unb64(b.enc_key, 32))), name: b.name, at_ms: Date.now() };
    return { status: 200, json: { state: "approved", fleet: FLEET, cert: b64(seal("sb.host-cert.v1", NATIVE, body, N)) } };
  };
  s.chainPage = async (origin, target) => ({ bytes: page(target) });
  return s;
}

/** The daemon's fetch: the chain read and the grant read (signatures not checked here: the service's own rows do). */
function daemonFetch(grantText) {
  return async (url) => {
    const u = new URL(url);
    if (u.pathname === "/api/fleet/v1/host/chain") return new Response(page(`${u.pathname}${u.search}`), { status: 200 });
    if (u.pathname === "/api/fleet/v1/host/grant") return new Response(grantReadBody({ gen: 1, bytes: grantText, result: null }), { status: 200 });
    return new Response("{}", { status: 404 });
  };
}

/**
 * Pair, run, grant one agent, send it `message`, await its turn's end. `s`: an empty state directory; `client`: the
 * grant's (claude or codex); `runtime`: the host's runtimes.json "default" entry, if any (user-clis.mjs); `spawnFn`
 * and `bins`: the agent's CLI (userDeps'). Resolves { paired, lines, replies, code, agent } after SIGTERM's drain.
 */
export async function runUserHost({ s, spawnFn, bins = {}, client = "claude", runtime = null, message = "hello", turnMs = 20_000, log = () => {} }) {
  if (runtime !== null) writeFileSync(join(s, "runtimes.json"), JSON.stringify({ default: runtime }), { mode: 0o600 });
  const tty = { write: (t) => log(t.trim()), ask: async () => null, close: () => {} };
  const FP = showFingerprint(await fleetFingerprint(FLEET, ENTRIES[0]));
  const paired = await pairCommand(["--fleet", FP, "--service", AUD], { ...userPairDeps(s), tty, service: pairService(), sleep: async () => {}, signal: new AbortController().signal });
  if (paired.line?.paired !== true) return { paired: paired.line };
  const pd = userPairDeps(s);
  const id = await classify(pd.paths, { machineId: pd.machineId, brokerUid: pd.rootUid, rootUid: pd.rootUid });
  const agent = newId(), now = Date.now();
  const chain = await replayChain(ENTRIES, { aud: AUD, fleet: FLEET });
  const grant = Buffer.from(seal("sb.host-grant.v1", NATIVE, {
    agents: [{ agent, broker: [], client, config: CONFIG, config_schema: 1, name: "worker", root: false, spend_cap_cents: 0, tags: [], workspace: [{ access: "write", path: "/work" }] }],
    at_ms: now - 2000, aud: AUD, auth_time_ms: now - 1000, cert: id.cert.hash, chain_seq: chain.seq, fleet: FLEET, gen: 1, host: id.cert.body.host,
    not_after_ms: now + 3_600_000, not_before_ms: now - 2000, offline: { horizon_s: 3600, revocation_check_s: 900 }, subscriptions: [], tags: [],
  }, N)).toString("utf8");
  let term;
  const terminated = new Promise((r) => { term = r; });
  const lines = [];
  // (the stop's handoff directory is the fixture's own, never the production /dev/shm one, whose files the stop takes)
  const d = await userDeps(s, { fetch: daemonFetch(grant), terminated, out: (l) => { log(l); lines.push(JSON.parse(l)); }, bins, listen: [], shm: join(s, "handoff"), ...(spawnFn ? { spawnFn } : {}),
    // (the fake CLIs need no CA bundle; a plain container has none, and codex's start would be refused for it)
    caCheck: () => true });
  d.sleep = (ms) => new Promise((r) => { setTimeout(r, Math.min(ms, 50)); });
  const run = hostRun(d);
  const replies = () => { try { return readFileSync(join(s, "agents", agent, "replies.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)); } catch { return []; } };
  try {
    await until(() => lines.some((l) => l.serving || l.refused));
    await until(() => d.agents.get(agent).active, 20_000);
    sendLocal(s, agent, message);
    await until(() => replies().some((r) => r.type === "turn_ended" || r.type === "turn_failed"), turnMs);
  } finally { term(); }
  const { code } = await run;
  return { paired: paired.line, lines, replies: replies(), code, agent, left: d.procs.count(null) };
}
