// DEV / M0 (user-dev.mjs): a user-mode host on a local fixture fleet. dev-keys gives the host's public keys and id;
// a fixture (here: what auth's `fleet dev-init` makes: a device, its genesis, a host certificate for those keys, a grant)
// is imported; the certificate must name this host; then `host --user run` reads its chain and grant from the kept
// bundle in process, applies the grant, and its agent becomes active, with the listener up on loopback.
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { b64, newId, keyFromSeed, seal, replayChain, unb64 } from "../lib/fleet/index.mjs";
import { classify } from "../lib/fleet/host/identity.mjs";
import { hostRun } from "../lib/fleet/host/host-main.mjs";
import { userDeps, userPairDeps } from "../lib/fleet/host/user-mode.mjs";
import { devImport, devKeys } from "../lib/fleet/host/user-dev.mjs";

const AUD = "https://dev.sagebrush.space";
const CONFIG = { files: { rw: [], ro: [] }, network: { mode: "full", allow: [], lan_allow: [] }, programs: "run", mcp_allow: null, gpu: false,
  resources: { memory_max_mb: 1024, tasks_max: 1024, cpu_weight: 100, cpu_quota_pct: null, io_weight: 100, disk_gb: 10, nofile: 65536 },
  wakes: [], turns: { per_day: 10, wall_s: 7200 } };
const until = async (f, ms = 20_000) => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => { setTimeout(r, 25); }); } };

/** What dev-init makes from dev-keys' output: a device, its genesis, the host's certificate, a grant for one agent. */
async function fixture(keysOut, { agent = newId(), certHost = keysOut.host } = {}) {
  const fleet = newId(), N = keyFromSeed(new Uint8Array(32).fill(201)), rec = keyFromSeed(new Uint8Array(32).fill(202)), dev = newId();
  const sN = { kind: "device", id: dev, alg: "ed25519", key: N.key };
  const genesis = seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: Date.now() - 60_000, auth_time_ms: Date.now() - 60_000,
    device: { id: dev, alg: "ed25519", key: b64(N.raw), name: "project", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N);
  const entries = [Buffer.from(genesis).toString("utf8")];
  const chain = await replayChain(entries.map((e) => new TextEncoder().encode(e)), { aud: AUD, fleet });
  const cert = seal("sb.host-cert.v1", sN, { fleet, aud: AUD, chain_seq: chain.seq, host: certHost, sign_key: keysOut.sign_key, enc_key: keysOut.enc_key,
    fingerprint: keysOut.fingerprint, name: "vm", at_ms: Date.now() - 30_000 }, N);
  const certHash = (await (await import("../lib/fleet/index.mjs")).verifyHostCert(cert, { aud: AUD, fleet, chain }).catch(() => null))?.hash ?? b64(new Uint8Array(32));
  const now = Date.now();
  const grant = seal("sb.host-grant.v1", sN, {
    agents: [{ agent, broker: ["browser", "messages"], client: "claude", config: CONFIG, config_schema: 1, name: "hello", root: false, spend_cap_cents: 0, tags: [], workspace: [{ access: "write", path: "/work" }] }],
    at_ms: now - 2000, aud: AUD, auth_time_ms: now - 1000, cert: certHash, chain_seq: chain.seq, fleet, gen: 1, host: certHost,
    not_after_ms: now + 30 * 86_400_000, not_before_ms: now - 2000, offline: { horizon_s: 3600, revocation_check_s: 900 }, subscriptions: [], tags: [],
  }, N);
  return { agent, fleet, bundle: { v: 1, aud: AUD, fleet, entries, cert: b64(cert), grant: Buffer.from(grant).toString("utf8") } };
}

test("dev-keys, then a fixture for those keys imported: PAIRED; run reads the chain and grant in process, the agent goes active, the listener is up on loopback; a certificate for another host id is refused", async () => {
  // a refusal first: the certificate names another host id
  const s0 = mkdtempSync(join(tmpdir(), "sb-user-dev0-"));
  const k0 = await devKeys(s0, userPairDeps(s0));
  const bad = await fixture(k0, { certHost: newId() });
  writeFileSync(join(s0, "b.json"), JSON.stringify(bad.bundle));
  await assert.rejects(devImport(s0, userPairDeps(s0), join(s0, "b.json")), (e) => e.code === "not_granted");

  const s = mkdtempSync(join(tmpdir(), "sb-user-dev-"));
  const k = await devKeys(s, userPairDeps(s));
  assert.deepEqual(Object.keys(k).sort(), ["enc_key", "fingerprint", "host", "sign_key", "v"]);
  assert.deepEqual(await devKeys(s, userPairDeps(s)), k, "the same host id and keys on a second call");
  assert.equal(unb64(k.enc_key).length, 32);
  const { agent, bundle } = await fixture(k);
  writeFileSync(join(s, "bundle.json"), JSON.stringify(bundle));
  const r = await devImport(s, userPairDeps(s), join(s, "bundle.json"));
  assert.equal(r.paired, true);
  const pd = userPairDeps(s);
  assert.equal((await classify(pd.paths, { machineId: pd.machineId, brokerUid: pd.rootUid, rootUid: pd.rootUid })).state, "PAIRED");
  let term;
  const lines = [];
  const d = await userDeps(s, { terminated: new Promise((res) => { term = res; }), out: (l) => lines.push(JSON.parse(l)), listen: ["127.0.0.1:0"], ephemeral: true });
  d.sleep = (ms) => new Promise((res) => { setTimeout(res, Math.min(ms, 50)); });
  assert.ok(lines.some((l) => l.warning === "dev_service"), "the dev service says so");
  const run = hostRun(d);
  await until(() => lines.some((l) => l.serving));
  await until(() => d.agents.get(agent).active);
  term();
  assert.equal((await run).code, 0, JSON.stringify(lines));
});
