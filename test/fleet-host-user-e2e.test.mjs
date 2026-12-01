// The user-mode host end to end, in process, as an ordinary user with no systemd: `host pair --user` (pair.mjs with
// user-mode.mjs userPairDeps) against a fake of the service's pairing contract, on a state directory that has no keys
// yet; then `host run --user` (host-main.mjs hostRun with userDeps) against a fake fetch serving the fleet's chain and a
// device-signed grant for this host listing one claude agent: PAIRED and serving (the unanchored audit warning
// shown), the grant applied, the agent active, a message from the person answered by its turn (the fake CLI), then
// SIGTERM's drain: exit 0, no turn left running.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "./host-linux-only.mjs";
import { b64, canonBytes, fleetFingerprint, hostFingerprint, keyFromSeed, newId, replayChain, seal, showFingerprint, unb64 } from "../lib/fleet/index.mjs";
import { parseChainTarget } from "../lib/fleet/core/chain-service.mjs";
import { grantReadBody } from "../lib/fleet/core/grant-service.mjs";
import { classify } from "../lib/fleet/host/identity.mjs";
import { pairCommand } from "../lib/fleet/host/pair.mjs";
import { hostRun } from "../lib/fleet/host/host-main.mjs";
import { sendLocal, userDeps, userPairDeps } from "../lib/fleet/host/user-mode.mjs";

const F = JSON.parse(readFileSync(new URL("./fixtures/fleet-fixtures.json", import.meta.url), "utf8"));
const FAKE = fileURLToPath(new URL("./fixtures/host-user/fake-claude.mjs", import.meta.url));
const enc = (s) => new TextEncoder().encode(s);
const AUD = F.aud, FLEET = F.ids.fleet, ENTRIES = F.objects.chain.map(enc);
const N = keyFromSeed(Buffer.from(F.keys["device-native"].seed, "hex"));
const NATIVE = { kind: "device", id: F.ids.device_native, alg: "ed25519", key: N.key };
// (config_schema 1, whole: none of it is enforced in user mode, where the agent runs with the user's own rights)
const CONFIG = { files: { rw: [], ro: [] }, network: { mode: "full", allow: [], lan_allow: [] }, programs: "run", mcp_allow: null, gpu: false,
  resources: { memory_max_mb: 1024, tasks_max: 1024, cpu_weight: 100, cpu_quota_pct: null, io_weight: 100, disk_gb: 10, nofile: 65536 },
  wakes: [], turns: { per_day: 10, wall_s: 7200 } };
const until = async (f, ms = 20_000) => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => { setTimeout(r, 25); }); } };

/** The service's pairing contract, approving at once (the app's approval: a certificate sealed by the native device). */
function pairService() {
  const s = { host: null };
  s.pair = async (origin, body) => {
    const b = JSON.parse(Buffer.from(body).toString("utf8"));
    s.host = b;
    s.pairing ??= newId();
    return { status: 200, json: { pairing: s.pairing, code: "abcdefgh", expires_at_ms: Date.now() + 600_000 } };
  };
  s.result = async () => {
    const chain = await replayChain(ENTRIES, { aud: AUD, fleet: FLEET });
    const b = s.host;
    const body = { fleet: FLEET, aud: AUD, chain_seq: chain.seq, host: b.host, sign_key: b.sign_key, enc_key: b.enc_key,
      fingerprint: b64(await hostFingerprint(b.host, unb64(b.sign_key, 32), unb64(b.enc_key, 32))), name: b.name, at_ms: Date.now() };
    return { status: 200, json: { state: "approved", fleet: FLEET, cert: b64(seal("sb.host-cert.v1", NATIVE, body, N)) } };
  };
  s.chainPage = async (origin, target) => {
    const after = parseChainTarget(target);
    return { bytes: canonBytes({ entries: ENTRIES.slice(after + 1).map((e) => Buffer.from(e).toString("utf8")), head: ENTRIES.length - 1 }) };
  };
  return s;
}

/** The daemon's fetch: the chain read and the grant read (signatures not checked here: the service's own rows do). */
function daemonFetch(grantText) {
  const log = [];
  const fetch = async (url) => {
    const u = new URL(url);
    log.push(u.pathname);
    if (u.pathname === "/api/fleet/v1/host/chain") {
      const after = parseChainTarget(`${u.pathname}${u.search}`);
      return new Response(canonBytes({ entries: ENTRIES.slice(after + 1).map((e) => Buffer.from(e).toString("utf8")), head: ENTRIES.length - 1 }), { status: 200 });
    }
    if (u.pathname === "/api/fleet/v1/host/grant") {
      if (grantText() === null) return new Response(JSON.stringify({ error: "no_grant" }), { status: 404 });
      return new Response(grantReadBody({ gen: 1, bytes: grantText(), result: null }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  };
  return { fetch, log };
}

test("user mode end to end: pair on a keyless state directory, run, receive a grant, start the agent, answer a message, drain on SIGTERM", async () => {
  const s = mkdtempSync(join(tmpdir(), "sb-user-e2e-"));
  const FP = showFingerprint(await fleetFingerprint(FLEET, ENTRIES[0]));
  // ---- host pair --user
  const svc = pairService();
  const tty = { write: () => {}, ask: async () => null, close: () => {} };
  const paired = await pairCommand(["--fleet", FP, "--service", AUD], { ...userPairDeps(s), tty, service: svc, sleep: async () => {}, signal: new AbortController().signal });
  assert.deepEqual(paired.line, { v: 1, paired: true });
  const pd = userPairDeps(s);
  const id = await classify(pd.paths, { machineId: pd.machineId, brokerUid: pd.rootUid, rootUid: pd.rootUid });
  assert.equal(id.state, "PAIRED");
  // ---- the grant this host will read: one claude agent, signed by the fleet's native device
  const A = newId(), now = Date.now();
  const chain = await replayChain(ENTRIES, { aud: AUD, fleet: FLEET });
  const grant = seal("sb.host-grant.v1", NATIVE, {
    agents: [{ agent: A, broker: [], client: "claude", config: CONFIG, config_schema: 1, name: "worker", root: false, spend_cap_cents: 0, tags: [], workspace: [{ access: "write", path: "/work" }] }],
    at_ms: now - 2000, aud: AUD, auth_time_ms: now - 1000, cert: id.cert.hash, chain_seq: chain.seq, fleet: FLEET, gen: 1, host: id.cert.body.host,
    not_after_ms: now + 3_600_000, not_before_ms: now - 2000, offline: { horizon_s: 3600, revocation_check_s: 900 }, subscriptions: [], tags: [],
  }, N);
  const text = Buffer.from(grant).toString("utf8");
  // ---- host run --user
  const { fetch } = daemonFetch(() => text);
  let term;
  const terminated = new Promise((r) => { term = r; });
  const lines = [];
  const d = await userDeps(s, { fetch, terminated, out: (l) => lines.push(JSON.parse(l)), spawnFn: (bin, argv, o) => spawn(process.execPath, [FAKE, ...argv], o) });
  d.sleep = (ms) => new Promise((r) => { setTimeout(r, Math.min(ms, 50)); });
  const run = hostRun(d);
  await until(() => lines.some((l) => l.serving));
  assert.ok(lines.some((l) => l.warning === "audit_unanchored"), "the unanchored audit warning shown");
  await until(() => d.agents.get(A).active, 90_000);
  sendLocal(s, A, "hello from the person");
  const replies = () => { try { return readFileSync(join(s, "agents", A, "replies.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)); } catch { return []; } };
  await until(() => replies().some((r) => r.type === "turn_ended"));
  assert.match(replies().find((r) => r.type === "reply").text, /^echo: hello from the person /);
  term();
  assert.equal((await run).code, 0, JSON.stringify(lines));
  assert.equal(d.procs.count(null), 0, "no turn left running");
});
