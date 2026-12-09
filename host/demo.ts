// `sagebrush-host demo`: DEMO ONLY (Dec 2026 walking skeleton, design plans/sagebrush-host-design.md). A host and a
// one-person fleet on this machine, with no fleet service: the fleet's first device ("the demo authority") lives in
// this machine's demo state, and stands in for the Keys page and the fleet Worker. The browser side is a page on a
// loopback origin (sagebrush branch host-demo, web/host-demo/): the person types the code printed here, the page makes
// its OWN Ed25519 device key (WebCrypto, never leaves the browser), the authority enrolls it in the chain (the page
// countersigns the add entry, as the core requires), and the page opens a terminal on this host over the real browser
// channel (Noise IK, a device-signed session record), exactly the wire protocol the real path uses.
//
// What is real: the host (lib/fleet/host, user mode), its listener, Noise, the device chain and grant verification,
// host-scope dispatch, the terminal (Bun's PTY). What is a stand-in: the fleet service (chain and grant reads are
// answered in process from the authority's state) and pairing (a printed code instead of the Keys page). The audience
// is DEV's, and the listener binds 127.0.0.1 only. Nothing here is the real pairing path.
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync, renameSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { homedir, hostname } from "node:os";
import { join } from "node:path";
import { randomInt } from "node:crypto";
import { b64, newId, random, unb64 } from "../lib/fleet/bytes.mjs";
import { applyChainEntry, canonBytes, fleetFingerprint, hostFingerprint, keyFromSeed, newRecoveryCode, recoveryKey, replayChain,
  seal, sealAdd, showFingerprint, signedBytes } from "../lib/fleet/index.mjs";
import { parseChainTarget } from "../lib/fleet/core/chain-service.mjs";
import { grantReadBody } from "../lib/fleet/core/grant-service.mjs";
import { classify } from "../lib/fleet/host/identity.mjs";
import { pairCommand } from "../lib/fleet/host/pair.mjs";
import { hostRun } from "../lib/fleet/host/host-main.mjs";
import { userDeps, userPairDeps } from "../lib/fleet/host/user-mode.mjs";

const AUD = "https://dev.sagebrush.space";
const CHAIN = "sb.device-chain.v1";
const CODE_MS = 10 * 60_000;
const USAGE = `usage: sagebrush-host demo [--port 7780] [--page http://127.0.0.1:8770] [--verbose]

  DEMO ONLY. Runs a host and a one-person demo fleet on this machine, with no fleet service, and prints a pairing
  code. Open the demo page (sagebrush branch host-demo: web/host-demo/), type the code, and a terminal opens here over
  the real browser channel. The host listens on 127.0.0.1:<port> only; pairing answers on 127.0.0.1:<port+1>.
  State: $XDG_STATE_HOME/sagebrush-host-demo (default ~/.local/state/sagebrush-host-demo). Delete it to start over.`;

type Authority = { v: 1; fleet: string; root: { id: string; seed: string }; recovery: string; entries: string[]; cert: string | null; grant_gen: number; grant?: string; grant_until?: number };

const txt = (b: Uint8Array) => new TextDecoder().decode(b);
const enc = (s: string) => new TextEncoder().encode(s);
const say = (s: string) => process.stdout.write(s + "\n");
const fail = (msg: string): never => { process.stderr.write(`sagebrush-host demo: ${msg}\n`); process.exit(2); };

function writeJson(path: string, v: unknown) {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(v, null, 2) + "\n", { mode: 0o600 });
  renameSync(tmp, path);
}

function args(argv: string[]) {
  const o = { port: 7780, page: "http://127.0.0.1:8770", verbose: false };
  for (let i = 0; i < argv.length; i++) {
    const [k, inline] = argv[i].split("=", 2);
    const v = inline ?? argv[++i];
    if (k === "--port") { o.port = Number(v); if (!Number.isInteger(o.port) || o.port < 1024 || o.port > 65534) fail("--port is 1024..65534"); }
    else if (k === "--page") { if (!/^http:\/\/(127\.0\.0\.1|localhost):\d+$/.test(v ?? "")) fail("--page is http://127.0.0.1:<port> or http://localhost:<port>"); o.page = v; }
    else if (k === "--verbose") { o.verbose = true; if (inline === undefined) i--; }
    else if (k === "--help" || k === "-h") { say(USAGE); process.exit(0); }
    else fail(`unknown argument ${argv[i]}\n${USAGE}`);
  }
  return o;
}

/** The demo fleet: its genesis, made once (the fleet id, a recovery code, the authority's device key). */
async function ensureFleet(path: string): Promise<Authority> {
  if (existsSync(path)) return JSON.parse(readFileSync(path, "utf8"));
  const now = Date.now(), fleet = newId(), code = newRecoveryCode();
  const R = await recoveryKey(code, fleet);
  const seed = random(32), N = keyFromSeed(seed), id = newId();
  const signer = { kind: "device", id, alg: "ed25519", key: N.key };
  const genesis = seal(CHAIN, signer, { fleet, aud: AUD, seq: 0, prev: "", at_ms: now, auth_time_ms: now, op: "genesis",
    device: { id, alg: "ed25519", key: b64(N.raw), name: "demo-authority", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(R.raw) } }, N);
  const a: Authority = { v: 1, fleet, root: { id, seed: b64(seed) }, recovery: code, entries: [txt(genesis)], cert: null, grant_gen: 0 };
  writeJson(path, a);
  return a;
}

export async function demoMain(argv: string[]) {
  const o = args(argv);
  const base = join(process.env.XDG_STATE_HOME || join(homedir(), ".local", "state"), "sagebrush-host-demo");
  const s = join(base, "host");
  mkdirSync(s, { recursive: true, mode: 0o700 }); chmodSync(base, 0o700); chmodSync(s, 0o700);
  const authPath = join(base, "authority.json");
  const a = await ensureFleet(authPath);
  const N = keyFromSeed(unb64(a.root.seed, 32));
  const ROOT = { kind: "device", id: a.root.id, alg: "ed25519", key: N.key };
  const entries = () => a.entries.map(enc);
  const page = (target: string) => canonBytes({ entries: a.entries.slice(parseChainTarget(target) + 1), head: a.entries.length - 1 });
  const name = (hostname().toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+/, "").slice(0, 32)) || "demo-host";

  // ---- pairing the host into the demo fleet (once): today's pair command, the authority answering as the service
  const pd = userPairDeps(s);
  if (!existsSync(join(s, "identity", "host-cert"))) {
    const svc: any = { host: null, pairing: newId() };
    svc.pair = async (_o: string, body: Uint8Array) => { svc.host = JSON.parse(txt(body)); return { status: 200, json: { pairing: svc.pairing, code: "demodemo", expires_at_ms: Date.now() + 600_000 } }; };
    svc.result = async () => {
      const chain = await replayChain(entries(), { aud: AUD, fleet: a.fleet }); const b = svc.host;
      const body = { fleet: a.fleet, aud: AUD, chain_seq: chain.seq, host: b.host, sign_key: b.sign_key, enc_key: b.enc_key,
        fingerprint: b64(await hostFingerprint(b.host, unb64(b.sign_key, 32), unb64(b.enc_key, 32))), name, at_ms: Date.now() };
      a.cert = b64(seal("sb.host-cert.v1", ROOT, body, N)); writeJson(authPath, a);
      return { status: 200, json: { state: "approved", fleet: a.fleet, cert: a.cert } };
    };
    svc.chainPage = async (_o: string, t: string) => ({ bytes: page(t) });
    const tty = { write: () => {}, ask: async () => null, close: () => {} };
    const FP = showFingerprint(await fleetFingerprint(a.fleet, entries()[0]));
    const r: any = await pairCommand(["--fleet", FP, "--service", AUD, "--name", name], { ...pd, tty, service: svc, sleep: async () => {}, signal: new AbortController().signal });
    if (r.line?.paired !== true) fail(`pairing the host into the demo fleet failed: ${JSON.stringify(r.line)}`);
  }
  const id: any = await classify(pd.paths, { machineId: pd.machineId, brokerUid: pd.rootUid, rootUid: pd.rootUid });
  const host = id.cert.body.host, hostKey = id.cert.body.enc_key;

  // ---- host.json: loopback listener, the demo page's origin admitted (DEV only), the terminal in $HOME
  const cfgPath = join(s, "host.json");
  const cfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : {};
  Object.assign(cfg, { listen: [`127.0.0.1:${o.port}`], dev_page_origins: [o.page] });
  writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 }); chmodSync(cfgPath, 0o600);

  // ---- the grant: host_engine (the person may open terminals), no agents; a new generation each start
  // (kept across restarts while it has a day left, so a paired page's host_gen stays current; /demo/status says it anyway)
  const now = Date.now();
  if (!a.grant || !a.grant_until || a.grant_until - now < 86_400_000) {
    a.grant_gen += 1;
    const chain0 = await replayChain(entries(), { aud: AUD, fleet: a.fleet });
    a.grant_until = now + 30 * 86_400_000;
    a.grant = txt(seal("sb.host-grant.v1", ROOT, { agents: [], host_engine: true, at_ms: now - 2000, aud: AUD, auth_time_ms: now - 1000,
      cert: id.cert.hash, chain_seq: chain0.seq, fleet: a.fleet, gen: a.grant_gen, host, not_after_ms: a.grant_until, not_before_ms: now - 300_000,
      offline: { horizon_s: 3600, revocation_check_s: 900 }, subscriptions: [], tags: [] }, N));
    writeJson(authPath, a);
  }
  const gen = a.grant_gen, grant = a.grant;
  const fetch = async (url: string) => {
    const u = new URL(url);
    if (u.pathname === "/api/fleet/v1/host/chain") return new Response(page(`${u.pathname}${u.search}`), { status: 200 });
    if (u.pathname === "/api/fleet/v1/host/grant") return new Response(grantReadBody({ gen, bytes: grant, result: null }), { status: 200 });
    return new Response("{}", { status: 404 });
  };

  let term: () => void = () => {};
  const terminated = new Promise<void>((r) => { term = r; });
  let pairSrvRef: { close(): void } | null = null;
  const stop = () => { try { pairSrvRef?.close(); } catch { /* closed */ } term(); };
  process.on("SIGINT", stop); process.on("SIGTERM", stop);
  let sync: any = null, serving = false;
  const d: any = await userDeps(s, { fetch, terminated, caCheck: () => true,
    out: (l: string) => { if (o.verbose) process.stderr.write(l + "\n"); const x = JSON.parse(l); if (x.serving) serving = true; if (x.warning === "listener_failed") fail(`the listener couldn't start on 127.0.0.1:${o.port} (${x.code}): is another host running? use --port`); } });
  const makeSync = d.makeSync;
  d.makeSync = (opts: any) => (sync = makeSync(opts));

  // ---- pairing a browser: a code, then the page's own key enrolled by the authority (the page countersigns)
  let code = "", codeUntil = 0;
  const newCode = () => { const A = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; code = Array.from({ length: 8 }, () => A[randomInt(A.length)]).join(""); codeUntil = Date.now() + CODE_MS; };
  newCode();
  const pending = new Map<string, { body: any; until: number }>();
  const json = (res: ServerResponse, status: number, v: unknown) => {
    res.writeHead(status, { "content-type": "application/json", "access-control-allow-origin": o.page, "cache-control": "no-store" });
    res.end(JSON.stringify(v));
  };
  const read = (req: IncomingMessage) => new Promise<any>((ok, no) => { let t = ""; req.on("data", (c) => { t += c; if (t.length > 4096) req.destroy(); }); req.on("end", () => { try { ok(JSON.parse(t)); } catch (e) { no(e); } }); });
  const pairSrv = createServer(async (req, res) => {
    if (req.headers.origin !== o.page) return json(res, 403, { error: "this page's origin isn't the demo page's (--page)" });
    if (req.method === "OPTIONS") { res.writeHead(204, { "access-control-allow-origin": o.page, "access-control-allow-methods": "POST", "access-control-allow-headers": "content-type", "access-control-max-age": "600" }); return res.end(); }
    if (req.method !== "POST") return json(res, 405, { error: "POST only" });
    try {
      const q = await read(req);
      if (req.url === "/demo/status") {
        // (public facts only: what a paired page needs to open a session now; no code, no key)
        return json(res, 200, { url: `ws://127.0.0.1:${o.port}/fleet/v1/channel`, aud: AUD, fleet: a.fleet, host, hostKey, host_gen: gen, host_name: name });
      }
      if (req.url === "/demo/pair/begin") {
        const typed = String(q.code ?? "").toUpperCase().replace(/[^A-Z0-9]/g, "");
        if (Date.now() > codeUntil) { newCode(); say(`The code expired. New pairing code: ${code.slice(0, 4)}-${code.slice(4)}`); return json(res, 410, { error: "That code expired. Use the new one printed in the host's terminal." }); }
        if (typed !== code) return json(res, 403, { error: "That isn't the code printed by sagebrush-host demo." });
        const key = unb64(String(q.device_key ?? ""), 32);
        const state = await replayChain(entries(), { aud: AUD, fleet: a.fleet });
        const t = Date.now();
        const body = { fleet: a.fleet, aud: AUD, seq: state.seq + 1, prev: state.head, at_ms: t, auth_time_ms: t, op: "add",
          device: { id: newId(), alg: "ed25519", key: b64(key), name: String(q.name ?? "demo-browser").toLowerCase().replace(/[^a-z0-9-]/g, "-").slice(0, 32) || "demo-browser", tier: "native" } };
        const p = newId(); pending.set(p, { body, until: t + 120_000 });
        return json(res, 200, { pending: p, to_sign: b64(signedBytes(CHAIN, ROOT, body)) });
      }
      if (req.url === "/demo/pair/finish") {
        const p = pending.get(String(q.pending)); pending.delete(String(q.pending));
        if (!p || Date.now() > p.until) return json(res, 410, { error: "That pairing attempt expired: start again." });
        const sig2 = unb64(String(q.sig ?? ""), 64);
        const bytes = sealAdd(ROOT, p.body, N, { sign: () => sig2 });
        const state = await replayChain(entries(), { aud: AUD, fleet: a.fleet });
        await applyChainEntry(state, bytes, { aud: AUD, fleet: a.fleet }); // (both signatures, the seq, the head: else it throws)
        a.entries.push(txt(bytes)); writeJson(authPath, a);
        if (sync) await sync.sync().catch(() => {});
        newCode(); // (single use)
        say(`Paired a browser (${p.body.device.name}). Next pairing code: ${code.slice(0, 4)}-${code.slice(4)}`);
        return json(res, 200, { url: `ws://127.0.0.1:${o.port}/fleet/v1/channel`, aud: AUD, fleet: a.fleet, host, hostKey, host_gen: gen,
          chain_seq: p.body.seq, device_id: p.body.device.id, host_name: name });
      }
      return json(res, 404, { error: "no such route" });
    } catch (e: any) { return json(res, 400, { error: `refused: ${String(e?.message ?? e).slice(0, 160)}` }); }
  });
  pairSrvRef = pairSrv;
  await new Promise<void>((ok, no) => { pairSrv.once("error", (e: any) => no(fail(`pairing can't listen on 127.0.0.1:${o.port + 1} (${e.code})`))); pairSrv.listen(o.port + 1, "127.0.0.1", () => ok()); });

  const run = hostRun(d);
  const t0 = Date.now();
  while (!serving && Date.now() - t0 < 30_000) await new Promise((r) => setTimeout(r, 50));
  if (!serving) fail("the host didn't start serving within 30 s");
  say(`sagebrush-host demo: serving on 127.0.0.1:${o.port} as "${name}" (DEMO: a local fleet, no Sagebrush account involved).`);
  say(`Open ${o.page}/ and type this pairing code: ${code.slice(0, 4)}-${code.slice(4)}`);
  say("Ctrl-C stops the host.");
  const r: any = await run;
  pairSrv.close();
  process.exit(r?.code ?? 0);
}
