// The web path to a host, end to end, with a REAL user-mode host (pair.mjs, hostRun with userDeps: the listener, the
// grant intake, the kernel and terminal providers) and the browser's side of the channel (client/web-channel.mjs, the
// module the site bundles), as Friday's path runs it: a fleet made fresh here as the keys page makes one (a
// browser-tier genesis device, then a "bind" of the site page's own key), never the shared fixtures' fleet, whose
// ready-made grant hid that nothing on the web issued one. The service is a stand-in over the host's fetch.
//   1. pair on a keyless state directory; run: PAIRED and serving, with NO grant;
//   2. the site page's channel, Origin https://dev.sagebrush.space (the DEV allowance), signed by the bound site key:
//      refused while the host has no grant (host scope isn't granted); a stranger's Origin refused before the upgrade;
//   3. the grant arrives as the keys page signs it (grantHostEngine's body: host_engine only, no agents) and the host
//      takes it by its own poll;
//   4. then the same open succeeds: a kernel (the fd protocol's stand-in gateway: a message and its answer) and a
//      terminal (bun and a real shell: a command and its output);
//   5. SIGTERM's drain: exit 0.
// (Linux only, as the host is; the terminal needs bun, as CI installs it)
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { connect, createServer } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import WebSocket from "ws";
import { test } from "./host-linux-only.mjs";
import { b64, canonBytes, fleetFingerprint, hostFingerprint, keyFromSeed, newId, replayChain, seal, showFingerprint, unb64 } from "../lib/fleet/index.mjs";
import { random } from "../lib/fleet/core/index.mjs";
import { parseChainTarget } from "../lib/fleet/core/chain-service.mjs";
import { grantReadBody, parseGrantTarget } from "../lib/fleet/core/grant-service.mjs";
import { classify } from "../lib/fleet/host/identity.mjs";
import { pairCommand } from "../lib/fleet/host/pair.mjs";
import { hostRun } from "../lib/fleet/host/host-main.mjs";
import { userDeps, userPairDeps } from "../lib/fleet/host/user-mode.mjs";
import { findOnPath } from "../lib/fleet/host/kernel-provider.mjs";
import { openWebChannel, streamSocket } from "../lib/fleet/client/web-channel.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const AUD = "https://dev.sagebrush.space", SITE = "https://dev.sagebrush.space";
const FAKE_FD = fileURLToPath(new URL("./helpers/fake-gateway-fd.mjs", import.meta.url));
const BUN = findOnPath("bun", process.env.PATH ?? "");
const enc = (s) => new TextEncoder().encode(s), dec = (b) => new TextDecoder().decode(b);
const until = async (f, ms = 20_000, what = "") => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error(`timed out: ${what}`); await new Promise((r) => { setTimeout(r, 50); }); } };
/** Whether something accepts a TCP connection on 127.0.0.1:port now. */
const accepts = (port) => new Promise((resolve) => { const c = connect(port, "127.0.0.1"); c.once("connect", () => { c.destroy(); resolve(true); }); c.once("error", () => resolve(false)); });
const freePort = () => new Promise((resolve) => { const srv = createServer(); srv.listen(0, "127.0.0.1", () => { const { port } = srv.address(); srv.close(() => resolve(port)); }); });

/** A fleet as the keys page makes it: a browser-tier genesis device, then its bind of the site page's key (7 days). */
async function freshFleet() {
  const fleet = newId(), nId = newId(), now = Date.now();
  const N = keyFromSeed(random(32)), R = keyFromSeed(random(32)), S = keyFromSeed(random(32));
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const genesis = seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: now, auth_time_ms: now,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "keys", tier: "browser" }, recovery_key: { alg: "ed25519", key: b64(R.raw) } }, N);
  const g = await replayChain([genesis], { aud: AUD, fleet });
  const binding = { id: newId(), at_ms: now, not_after_ms: now + 7 * 86_400_000 };
  const bind = seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 1, prev: g.head, op: "bind", at_ms: now, auth_time_ms: now, binding: binding.id, device: nId,
    bound: [{ purpose: "channel-sign", alg: "ed25519", key: b64(S.raw) }], not_after_ms: binding.not_after_ms, request: b64(random(32)) }, N);
  return { fleet, nId, N, sN, S, binding, entries: [genesis, bind] };
}

/** The service's pairing contract (approving at once, as the keys page's Approve does), and its chain page. */
function pairService(f) {
  const s = { host: null, pairing: newId() };
  const page = (target) => canonBytes({ entries: f.entries.slice(parseChainTarget(target) + 1).map((e) => dec(e)), head: f.entries.length - 1 });
  s.pair = async (origin, body) => { s.host = JSON.parse(dec(body)); return { status: 200, json: { pairing: s.pairing, code: "abcdefgh", expires_at_ms: Date.now() + 600_000 } }; };
  s.result = async () => {
    const chain = await replayChain(f.entries, { aud: AUD, fleet: f.fleet });
    const b = s.host;
    const body = { fleet: f.fleet, aud: AUD, chain_seq: chain.seq, host: b.host, sign_key: b.sign_key, enc_key: b.enc_key,
      fingerprint: b64(await hostFingerprint(b.host, unb64(b.sign_key, 32), unb64(b.enc_key, 32))), name: b.name, at_ms: Date.now() };
    return { status: 200, json: { state: "approved", fleet: f.fleet, cert: b64(seal("sb.host-cert.v1", f.sN, body, f.N)) } };
  };
  s.chainPage = async (origin, target) => ({ bytes: page(target) });
  return { s, page };
}

test("the web path: a host paired from the keys page has no grant and refuses the site's channel; with the keys page's host_engine grant, the DEV site origin opens a kernel and a terminal", { timeout: 300_000 }, async (t) => {
  const s = tmpDir("sb-web-path-e2e-");
  const f = await freshFleet();
  const { s: service, page } = pairService(f);
  // 1. pair
  const tty = { write: () => {}, ask: async () => null, close: () => {} };
  const FP = showFingerprint(await fleetFingerprint(f.fleet, f.entries[0]));
  const paired = await pairCommand(["--fleet", FP, "--service", AUD], { ...userPairDeps(s), tty, service, sleep: async () => {}, signal: new AbortController().signal });
  assert.equal(paired.line?.paired, true, JSON.stringify(paired.line));
  const pd = userPairDeps(s);
  const id = await classify(pd.paths, { machineId: pd.machineId, brokerUid: pd.rootUid, rootUid: pd.rootUid });
  const host = id.cert.body.host, hostKey = unb64(id.cert.body.enc_key, 32);
  // (the engine: the fd stand-in as the kernel, bun's helper for the terminal)
  writeFileSync(join(s, "host.json"), JSON.stringify({ kernel_cmd: [process.execPath, FAKE_FD], ...(BUN ? { terminal_bun: BUN } : {}) }), { mode: 0o600 });
  // the service's host routes: the chain, and the grant (none at first; then { gen, text }). The grant route takes only
  //  its own target grammar (parseGrantTarget, as the Worker's handler: anything else is 400 bad_form)
  const svc = { grant: null };
  const asJson = (status, v) => new Response(JSON.stringify(v), { status, headers: { "content-type": "application/json" } });
  const fetch = async (url) => {
    const u = new URL(url);
    if (u.pathname === "/api/fleet/v1/host/chain") return new Response(page(`${u.pathname}${u.search}`), { status: 200 });
    if (u.pathname === "/api/fleet/v1/host/grant") {
      let want;
      try { want = parseGrantTarget(`${u.pathname}${u.search}`); } catch { return asJson(400, { error: "bad_form" }); }
      if (!svc.grant || (want !== null && want !== svc.grant.gen)) return asJson(404, { error: "no_grant" });
      return new Response(grantReadBody({ gen: svc.grant.gen, bytes: svc.grant.text, result: null }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  };
  // (a grant as the keys page signs it, grantHostEngine's body; engine on or off)
  const grantOf = async (gen, engine) => {
    const now = Date.now(), chain = await replayChain(f.entries, { aud: AUD, fleet: f.fleet });
    return { gen, text: dec(seal("sb.host-grant.v1", f.sN, { fleet: f.fleet, aud: AUD, chain_seq: chain.seq, host, gen, cert: id.cert.hash, at_ms: now, not_before_ms: now - 60_000,
      not_after_ms: now + 30 * 86_400_000, auth_time_ms: now, agents: [], tags: [], subscriptions: [], offline: { revocation_check_s: 900, horizon_s: 3600 }, host_engine: engine }, f.N)) };
  };
  // (the generation the host has applied, from its own accepted hint: only its poll writes it)
  const applied = () => { try { return JSON.parse(readFileSync(join(s, "grants", "accepted"), "utf8")).gen; } catch { return null; } };
  const port = await freePort();
  let term;
  const terminated = new Promise((r) => { term = r; });
  const lines = [];
  const d = await userDeps(s, { fetch, terminated, out: (l) => lines.push(JSON.parse(l)), listen: [`127.0.0.1:${port}`], shm: join(s, "handoff"), caCheck: () => true });
  d.sleep = (ms) => new Promise((r) => { setTimeout(r, Math.min(ms, 50)); });
  const run = hostRun(d);
  try {
    await until(() => lines.some((l) => l.serving || l.refused), 20_000, "serving");
    assert.ok(lines.some((l) => l.state === "PAIRED" && l.serving), JSON.stringify(lines.slice(-5)));
    // ("serving" can be said before the listener has bound its port: wait for the port itself, so a refusal below is
    //  the host's answer and never a socket that wasn't there yet)
    await until(() => accepts(port), 20_000, "the listener's port");
    // 2. the site page's channel, as the site opens it: from the DEV site origin, signed by the bound key
    const open = (hostGen, origin = SITE) => openWebChannel({
      url: `ws://127.0.0.1:${port}/fleet/v1/channel`, connect: (u) => new WebSocket(u, { headers: { origin }, perMessageDeflate: false }),
      aud: AUD, fleet: f.fleet, host, hostKey, host_gen: hostGen, chain_seq: 1, device: { id: f.nId, key: f.S }, binding: { ...f.binding }, scope: "host", handshakeMs: 5000,
    });
    // (the host's own reason for the latest refused browser open, from its log)
    const refusedWhy = async () => { await until(() => lines.some((l) => l.listener?.refused === "browser"), 5000, "the host's refusal line"); const r = lines.filter((l) => l.listener?.refused === "browser").pop(); lines.length = 0; return r.listener.why; };
    lines.length = 0;
    // no grant at all: the site sends host_gen 0 (host-session.ts: no ack, no stored gen), which the protocol refuses
    const noGrant = await open(0).then(() => null, (e) => e);
    assert.equal(noGrant?.code, "refused", `no grant: refused (${noGrant?.code} ${noGrant?.message})`);
    assert.equal(await refusedWhy(), "bad_form", "...by the host: host_gen 0 is no generation");
    // a stranger's Origin: refused before the upgrade, with a bare 404
    const stranger = await open(1, "https://evil.test").then(() => null, (e) => e);
    assert.equal(stranger?.code, "unreachable", "a stranger's Origin: refused before the upgrade");
    const raw = await new Promise((resolve) => { const w = new WebSocket(`ws://127.0.0.1:${port}/fleet/v1/channel?x=1`, { headers: { origin: "https://evil.test" } }); w.once("unexpected-response", (_q, res) => resolve(res.statusCode)); w.once("open", () => { w.close(); resolve(101); }); w.once("error", () => resolve(0)); });
    assert.equal(raw, 404, "...the upgrade answered with HTTP 404");
    // 3. a real grant with the engine OFF, applied by the host's own poll (its accepted hint), then the open: not_granted
    svc.grant = await grantOf(1, false);
    await until(() => applied() === 1, 120_000, "the host's poll applies gen 1");
    lines.length = 0;
    const off = await open(1).then(() => null, (e) => e);
    assert.equal(off?.code, "refused", `engine off: refused (${off?.code} ${off?.message})`);
    assert.equal(await refusedWhy(), "not_granted", "...by the host's permission check: host scope isn't granted");
    // 4. the keys page's grant (engine on), applied by the host's own poll BEFORE any open: then exactly one open succeeds
    svc.grant = await grantOf(2, true);
    await until(() => applied() === 2, 120_000, "the host's poll applies gen 2 (no open meanwhile)");
    const ch = await open(2);
    t.after(() => { try { ch.close(); } catch { /* (closed) */ } });
    // the kernel, opened as the site opens it (fleet-channel.ts openHostKernel: { lang }): one message and its answer
    const k = streamSocket(await ch.session.open("kernel", { lang: "python" }).catch((e) => { throw new Error(`${e.message}; host said: ${JSON.stringify(lines.filter((l) => l.stream || l.kernel || l.listener).slice(-6))}`); }));
    const got = [];
    k.onmessage = (m) => got.push(m.data);
    await until(() => k.readyState === 1, 10_000, "the kernel stream");
    k.send(JSON.stringify({ echo: "1+1" }));
    await until(() => got.some((x) => { try { return JSON.parse(x).echoed === "1+1"; } catch { return false; } }), 20_000, "the kernel's answer");
    k.close(1000);
    // the terminal: a command and its output (bun's helper, a real shell)
    if (BUN) {
      const st = await ch.session.open("terminal", {});
      // (only data frames, tag 0, are the shell's output: a control frame's payload never counts)
      let out = "";
      (async () => { for await (const m of st) if (m instanceof Uint8Array && m[0] === 0) out += dec(m.subarray(1)); })().catch(() => {});
      await st.send(new Uint8Array([0, ...enc("echo WEB$((40+2))PATH; exit 0\n")]));
      await until(() => out.includes("WEB42PATH"), 20_000, "the terminal's output");
    } else t.diagnostic("no bun on PATH: the terminal leg skipped (CI installs bun)");
  } finally { term(); }
  const { code } = await run;
  assert.equal(code, 0, JSON.stringify(lines.slice(-5)));
  assert.equal(await accepts(port), false, "the drain closed the listener: a fresh connection is refused");
});
