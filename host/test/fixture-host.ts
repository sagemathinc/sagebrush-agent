// TEST ONLY, never released: the host as a compiled binary against the test fixtures' fleet (a fake service in process),
// so the bundled code (the same modules as host/main.ts) can be driven end to end. argv: <stateDir> <port> <pyBin> <pair|run>
import { writeFileSync, mkdirSync } from "node:fs";
import * as idx from "../../lib/fleet/index.mjs";
import * as cs from "../../lib/fleet/core/chain-service.mjs";
import * as gs from "../../lib/fleet/core/grant-service.mjs";
import * as ident from "../../lib/fleet/host/identity.mjs";
import * as pairm from "../../lib/fleet/host/pair.mjs";
import * as hm from "../../lib/fleet/host/host-main.mjs";
import * as um from "../../lib/fleet/host/user-mode.mjs";
import F from "../../test/fixtures/fleet-fixtures.json" with { type: "json" };

import { join } from "node:path";
import { SELF_TERMINAL_HELPER } from "../../lib/fleet/host/compiled.mjs";
// (as host/main.ts: the binary is its own terminal helper; the helper ends the process itself)
if (process.argv[2] === SELF_TERMINAL_HELPER) { process.argv.splice(2, 1); await (await import("../../lib/fleet/host/terminal-helper.mjs")).main(); await new Promise(() => {}); }
const [s, port, py, mode] = process.argv.slice(2);
const T0 = performance.timeOrigin;
const { b64, canonBytes, fleetFingerprint, hostFingerprint, keyFromSeed, newId, replayChain, seal, showFingerprint, unb64 } = idx;
const { parseChainTarget } = cs;
const { grantReadBody } = gs;
const { classify } = ident;
const { pairCommand } = pairm;
const { hostRun } = hm;
const { userDeps, userPairDeps } = um;
const tImported = performance.now();
const enc = (x) => new TextEncoder().encode(x);
const AUD = F.aud, FLEET = F.ids.fleet, ENTRIES = F.objects.chain.map(enc);
const N = keyFromSeed(Buffer.from(F.keys["device-native"].seed, "hex"));
const NATIVE = { kind: "device", id: F.ids.device_native, alg: "ed25519", key: N.key };
const page = (target) => canonBytes({ entries: ENTRIES.slice(parseChainTarget(target) + 1).map((e) => Buffer.from(e).toString("utf8")), head: ENTRIES.length - 1 });
const say = (o) => process.stdout.write(JSON.stringify(o) + "\n");
if (mode === "pair") {
  const svc = { host: null, pairing: newId() };
  svc.pair = async (_o, body) => { svc.host = JSON.parse(Buffer.from(body).toString("utf8")); return { status: 200, json: { pairing: svc.pairing, code: "abcdefgh", expires_at_ms: Date.now() + 600_000 } }; };
  svc.result = async () => {
    const chain = await replayChain(ENTRIES, { aud: AUD, fleet: FLEET }); const b = svc.host;
    const body = { fleet: FLEET, aud: AUD, chain_seq: chain.seq, host: b.host, sign_key: b.sign_key, enc_key: b.enc_key,
      fingerprint: b64(await hostFingerprint(b.host, unb64(b.sign_key, 32), unb64(b.enc_key, 32))), name: b.name, at_ms: Date.now() };
    return { status: 200, json: { state: "approved", fleet: FLEET, cert: b64(seal("sb.host-cert.v1", NATIVE, body, N)) } };
  };
  svc.chainPage = async (_o, t) => ({ bytes: page(t) });
  const tty = { write: () => {}, ask: async () => null, close: () => {} };
  const FP = showFingerprint(await fleetFingerprint(FLEET, ENTRIES[0]));
  const r = await pairCommand(["--fleet", FP, "--service", AUD], { ...userPairDeps(s), tty, service: svc, sleep: async () => {}, signal: new AbortController().signal });
  say({ paired: r.line }); process.exit(0);
}
const pd = userPairDeps(s);
const id = await classify(pd.paths, { machineId: pd.machineId, brokerUid: pd.rootUid, rootUid: pd.rootUid });
mkdirSync(join(s, "work"), { recursive: true });
writeFileSync(join(s, "host.json"), JSON.stringify({ kernel_cmd: [py, "-m", "sagebrush.remote.fd"], kernel_workdir: join(s, "work") }), { mode: 0o600 });
const now = Date.now(), chain = await replayChain(ENTRIES, { aud: AUD, fleet: FLEET });
const grant = Buffer.from(seal("sb.host-grant.v1", NATIVE, { agents: [], host_engine: true,
  at_ms: now - 2000, aud: AUD, auth_time_ms: now - 1000, cert: id.cert.hash, chain_seq: chain.seq, fleet: FLEET, gen: 1, host: id.cert.body.host,
  not_after_ms: now + 36_000_000, not_before_ms: now - 2000, offline: { horizon_s: 3600, revocation_check_s: 900 }, subscriptions: [], tags: [] }, N)).toString("utf8");
const fetch = async (url) => { const u = new URL(url);
  if (u.pathname === "/api/fleet/v1/host/chain") return new Response(page(`${u.pathname}${u.search}`), { status: 200 });
  if (u.pathname === "/api/fleet/v1/host/grant") return new Response(grantReadBody({ gen: 1, bytes: grant, result: null }), { status: 200 });
  return new Response("{}", { status: 404 }); };
let term; const terminated = new Promise((r) => { term = r; });
process.on("SIGTERM", () => term());
const d = await userDeps(s, { fetch, terminated, out: (l) => { const o = JSON.parse(l); if (o.serving) say({ serving: true, ms_since_start: Math.round(performance.now()), import_ms: Math.round(tImported), host: id.cert.body.host, enc_key: id.cert.body.enc_key, chain_seq: chain.seq }); else say({ log: o }); },
  listen: [`127.0.0.1:${port}`], shm: join(s, "handoff"), caCheck: () => true });
const { code } = await hostRun(d);
say({ exit: code }); process.exit(code ?? 0);
