// `sagebrush-agent eval` (lib/fleet/client/eval.mjs, channel.mjs) end to end: the client's streams-mode, host-scope
// session through the real listener (user mode's startHostListener), the hub's serveStreams and dispatch, a kernel
// stream served by a provider under the kernel stream's contract (test/helpers/fake-kernel-provider.mjs) that spawns a
// fake gateway (test/fixtures/fake-gateway.mjs: the gateway's JSON lines on fd 3, canned runs). Rows: python "2+3"
// prints 5; an error run exits 1 with its traceback; a session refused for the grant's host_engine, and an open no
// provider serves, each a clear message and exit 1; --json the raw events; a stale DPoP nonce retried once; the
// stream's end ends fd 3's input, then the (fake) group signal for a child that lingers. Unit rows: the DPoP proof's
// shape and signature, the thumbprint, the SSE chunks. With SB_ENGINE_CMD set (e.g. "node <sagebrush>/dist/src/cli.js"),
// one more row runs the four demo lines through the real `--gateway-fd`.
// Three-client rule (claude, codex, opencode): n/a because the kernel path runs no agent CLI.
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "./host-linux-only.mjs";
import { b64, newId, keyFromSeed, seal, applyChainEntry as apply, hostFingerprint, verifyHostCert } from "../lib/fleet/index.mjs";
import { x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { checkConfig } from "../lib/fleet/client/channel.mjs";
import { chunkEvents, dpopProof, main, pageKey, refusalText, ROUTES, SYNTHETIC_BASE, thumbprint } from "../lib/fleet/client/eval.mjs";
import { kernelProvider } from "./helpers/fake-kernel-provider.mjs";

const AUD = "https://dev.sagebrush.space";
const FAKE = fileURLToPath(new URL("./fixtures/fake-gateway.mjs", import.meta.url));

/** A fleet (one native device), this host's certificate and keys, a user-mode host listening with the hub's providers,
 *  and the person's client config (0600). o: { hostEngine, kernel (the provider's options, or null for none) }. */
async function world(t, { hostEngine = true, kernel = {} } = {}) {
  const fleet = newId(), ctx = { aud: AUD, fleet };
  const seed = new Uint8Array(32).fill(201), N = keyFromSeed(seed), nId = newId(), rec = keyFromSeed(new Uint8Array(32).fill(202));
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const chain = (await apply(null, seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N), ctx)).state;
  const host = newId(), H = keyFromSeed(new Uint8Array(32).fill(203)), encKey = x25519Generate();
  const fp = await hostFingerprint(host, H.raw, encKey.raw);
  const certBytes = seal("sb.host-cert.v1", sN, { fleet, aud: AUD, chain_seq: 0, host, sign_key: b64(H.raw), enc_key: b64(encKey.raw), fingerprint: b64(fp), name: "box", at_ms: 1 }, N);
  const cert = await verifyHostCert(certBytes, { aud: AUD, fleet, chain });

  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const dir = mkdtempSync(join(tmpdir(), "fleet-eval-"));
  const g = { gen: 3, hostEngine };
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: g.gen, host_engine: g.hostEngine, agents: [] } })), get highwater() { return { gen: g.gen }; } },
    registry: { agent: () => ({ state: "running" }) }, deprovision: { record: () => null } };
  const x = { pin: { aud: AUD, fleet }, cert, keys: { enc: encKey }, store, sync: { snapshot: () => chain, sync: async () => ({ status: "current" }) } };
  const hub = makeHub();
  const logs = [], kills = [], children = [];
  if (kernel) {
    hub.providers.set("kernel", kernelProvider({ command: [process.execPath, FAKE], log: (l) => logs.push(l), onSpawn: (c) => children.push(c),
      kill: (pid, sig) => { kills.push([pid, sig]); try { process.kill(Math.abs(pid), sig); } catch { /* (gone) */ } }, ...kernel }));
  }
  const out = [];
  const L = await startHostListener(x, { s: dir, agents: new UserAgents(join(dir, "run")), hub, uid: process.getuid(), out: (e) => out.push(e), listenOverride: ["127.0.0.1:0"], ephemeral: true, kernel: kernel !== null });
  t.after(async () => { await L.close().catch(() => {}); rmSync(dir, { recursive: true, force: true }); });
  const config = join(dir, "client.json");
  writeFileSync(config, JSON.stringify({ aud: AUD, fleet, host, host_enc_key: b64(encKey.raw), host_gen: 3, device: { id: nId, seed: Buffer.from(seed).toString("hex") } }), { mode: 0o600 });
  const to = `127.0.0.1:${L.addresses()[0].port}`;
  /** The command, its output captured: { code, out, err }. */
  const run = async (...args) => {
    let o = "", e = "";
    const code = await main(["--config", config, "--to", to, ...args], { stdout: { write: (s) => { o += s; } }, stderr: { write: (s) => { e += s; } } });
    return { code, out: o, err: e };
  };
  return { g, hub, L, logs, kills, children, out, run, dir };
}

/** Wait for cond() within ms. */
async function until(cond, what, ms = 10_000) {
  for (const t0 = Date.now(); !cond(); await new Promise((r) => setTimeout(r, 20))) if (Date.now() - t0 > ms) throw new Error(`${what}: not within ${ms} ms`);
}

test("python \"2+3\" prints 5 and exits 0: a host-scope streams session, a kernel stream, hello, g.bind, g.run, g.events; the stream's end ends the gateway", async (t) => {
  const w = await world(t);
  const r = await w.run("--lang", "python", "2+3");
  assert.deepEqual(r, { code: 0, out: "5\n", err: "" });
  // (the hub saw one host-scope session open one kernel stream, audited)
  const lines = w.out.filter((e) => e.stream).map((e) => e.stream);
  assert.deepEqual(lines.map((l) => [l.scope, l.type, l.outcome]), [["host", "kernel", "open"]]);
  // (the requests in order, as the gateway saw them; and the gateway ended at the end of its input, unsignalled)
  await until(() => w.children[0]?.exitCode !== null, "the gateway's exit");
  assert.deepEqual(w.logs.filter((l) => l.startsWith("stderr: rpc")), ["stderr: rpc g.bind", "stderr: rpc g.run", "stderr: rpc g.events"]);
  assert.equal(w.children[0].exitCode, 0, "its close 1000");
  assert.deepEqual(w.kills, [], "no signal: it ended at the end of its input");
  // (a display is its text/plain; another language goes to the gateway as its mode)
  assert.deepEqual(await w.run("--lang", "sage", "show(7)"), { code: 0, out: "7\n", err: "" });
  assert.deepEqual(await w.run("--lang", "matlab", "sum([1 2 3])"), { code: 0, out: "matlab: sum([1 2 3])\n", err: "" });
});

test("an error run exits 1 with its traceback on stderr", async (t) => {
  const w = await world(t);
  const r = await w.run("--lang", "python", "1/0");
  assert.equal(r.code, 1);
  assert.equal(r.out, "");
  assert.match(r.err, /^Traceback \(most recent call last\):\n[\s\S]*ZeroDivisionError: division by zero\n$/);
});

test("refusals: a grant without host_engine refuses the session, and a host with no kernel provider refuses the open; each a clear message and exit 1", async (t) => {
  const off = await world(t, { hostEngine: false });
  const r = await off.run("--lang", "python", "2+3");
  assert.equal(r.code, 1);
  assert.equal(r.out, "");
  assert.match(r.err, /^error: the host refused the session \(close 1008\): the host's grant without host_engine/);
  assert.equal(off.children.length, 0, "no kernel spawned");
  const none = await world(t, { kernel: null });
  const r2 = await none.run("--lang", "python", "2+3");
  assert.deepEqual(r2, { code: 1, out: "", err: `error: ${refusalText("unknown-type")}\n` });
  // (--json: the same refusal as a cli_error line)
  const r3 = await none.run("--json", "--lang", "python", "2+3");
  assert.deepEqual(JSON.parse(r3.out), { type: "cli_error", message: refusalText("unknown-type") });
  assert.equal(r3.code, 1);
});

test("--json prints the run's raw events, one per line, as the gateway sent them", async (t) => {
  const w = await world(t);
  const r = await w.run("--json", "--lang", "python", "2+3");
  assert.equal(r.code, 0);
  assert.equal(r.err, "");
  assert.deepEqual(r.out.trim().split("\n").map((l) => JSON.parse(l)), [
    { seq: 1, type: "start" }, { seq: 2, type: "stream", name: "stdout", text: "5\n" }, { seq: 3, type: "terminal", outcome: { status: "ok", ms: 1 } }]);
  const e = await w.run("--json", "--lang", "python", "1/0");
  assert.equal(e.code, 1);
  assert.equal(JSON.parse(e.out.trim().split("\n").at(-1)).outcome.status, "error");
});

test("a stale DPoP nonce (401 use_dpop_nonce) is retried once with the answer's nonce", async (t) => {
  const w = await world(t, { kernel: { command: [process.execPath, FAKE, "--stale-nonce"] } });
  assert.deepEqual(await w.run("--lang", "python", "2+3"), { code: 0, out: "5\n", err: "" });
  assert.deepEqual(w.logs.filter((l) => l.startsWith("stderr: rpc")), ["stderr: rpc g.bind", "stderr: rpc g.bind", "stderr: rpc g.run", "stderr: rpc g.events"]);
});

test("the provider: a gateway still there graceMs after its input ended gets SIGTERM to its group (the kill injected)", async (t) => {
  const w = await world(t, { kernel: { command: [process.execPath, FAKE, "--linger"], graceMs: 100 } });
  assert.deepEqual(await w.run("--lang", "python", "2+3"), { code: 0, out: "5\n", err: "" });
  await until(() => w.kills.length > 0, "the signal");
  const pid = w.children[0].pid;
  assert.deepEqual(w.kills[0], [-pid, "SIGTERM"], "the child's own group");
  await until(() => w.children[0].exitCode !== null || w.children[0].signalCode !== null, "the gateway's end");
});

test("usage: --lang one of the four and some code, else exit 2", async () => {
  for (const argv of [[], ["2+3"], ["--lang", "ruby", "2+3"], ["--lang", "python"], ["--bogus", "--lang", "python", "x"], ["--lang"]]) {
    let e = "";
    assert.equal(await main(argv, { stdout: { write() {} }, stderr: { write: (s) => { e += s; } } }), 2, JSON.stringify(argv));
    assert.match(e, /^usage: sagebrush-agent eval/);
  }
});

test("the config: a host-scope client needs no agent; a present agent is still checked", () => {
  const c = { aud: AUD, fleet: newId(), host: newId(), host_enc_key: b64(new Uint8Array(32).fill(9)), host_gen: 0, device: { id: newId(), seed: "11".repeat(32) } };
  assert.equal(checkConfig(c, { agent: false }).agent, null);
  assert.throws(() => checkConfig(c), /the client config's agent/);
  assert.throws(() => checkConfig({ ...c, agent: "x" }, { agent: false }), /the client config's agent/);
});

test("the DPoP proof (RFC 9449): typ dpop+jwt, ES256 by the page key (public JWK only), htm and htu per the gateway's table, ath the token's hash, the nonce, a fresh jti; the signature verifies", () => {
  const key = pageKey();
  assert.deepEqual(Object.keys(key.jwk).sort(), ["crv", "kty", "x", "y"]);
  // (RFC 7638: the required members in lexicographic order, no whitespace)
  const canon = `{"crv":"P-256","kty":"EC","x":"${key.jwk.x}","y":"${key.jwk.y}"}`;
  assert.equal(key.jkt, createHash("sha256").update(canon).digest("base64url"));
  assert.equal(thumbprint(key.jwk), key.jkt);
  const token = "tok-abc", nonce = "n0nce";
  const now = 1_800_000_123_456;
  for (const [rpc, ref, htm, path] of [["g.bind", {}, "POST", "/bindings"], ["g.run", { b: "b1" }, "POST", "/bindings/b1/runs"], ["g.events", { b: "b1", r: "r1", after: 0 }, "GET", "/bindings/b1/runs/r1/events"]]) {
    const p = dpopProof({ key, rpc, ref, token, nonce, now });
    const [h, c, s] = p.split(".");
    assert.deepEqual(JSON.parse(Buffer.from(h, "base64url")), { typ: "dpop+jwt", alg: "ES256", jwk: key.jwk });
    const claims = JSON.parse(Buffer.from(c, "base64url"));
    assert.deepEqual(Object.keys(claims).sort(), ["ath", "htm", "htu", "iat", "jti", "nonce"]);
    assert.equal(claims.htm, htm);
    assert.equal(claims.htu, SYNTHETIC_BASE + path);
    assert.equal(ROUTES[rpc].method, htm);
    assert.equal(claims.iat, 1_800_000_123);
    assert.equal(claims.ath, createHash("sha256").update(token).digest("base64url"));
    assert.equal(claims.nonce, nonce);
    assert.match(claims.jti, /^[A-Za-z0-9_-]{22,64}$/);
    const sig = Buffer.from(s, "base64url");
    assert.equal(sig.length, 64, "IEEE P1363 r||s");
    assert.ok(verify("sha256", Buffer.from(`${h}.${c}`), { key: createPublicKey({ key: key.jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" }, sig));
  }
  const a = JSON.parse(Buffer.from(dpopProof({ key, rpc: "g.bind", ref: {}, token }).split(".")[1], "base64url"));
  const b = JSON.parse(Buffer.from(dpopProof({ key, rpc: "g.bind", ref: {}, token }).split(".")[1], "base64url"));
  assert.notEqual(a.jti, b.jti, "a fresh jti per proof");
  assert.equal("nonce" in a, false, "no nonce known: none claimed");
  assert.throws(() => dpopProof({ key, rpc: "g.nope", ref: {}, token }), /no route/);
});

test("the events' SSE chunks: each data line's JSON", () => {
  assert.deepEqual(chunkEvents('id: 3\ndata: {"seq":3,"type":"stream","text":"a"}\n\n'), [{ seq: 3, type: "stream", text: "a" }]);
  assert.deepEqual(chunkEvents("id: 1\n\n"), []);
});

const ENGINE = process.env.SB_ENGINE_CMD;
test("the real engine (SB_ENGINE_CMD): the four demo lines through `--gateway-fd 3`", { skip: ENGINE ? false : "SB_ENGINE_CMD isn't set", timeout: 600_000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "fleet-eval-engine-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const w = await world(t, { kernel: { command: ENGINE.trim().split(/\s+/), dir } });
  for (const [lang, code, want] of [["sage", "factor(2^64-1)", /3 \* 5 \* 17 \* 257 \* 641 \* 65537 \* 6700417/], ["python", "2+3", /^5$/m],
    ["magma", "Factorization(100)", /\[ <2, 2>, <5, 2> \]/], ["matlab", "sum([1 2 3])", /ans =\s+6/]]) {
    const r = await w.run("--lang", lang, code);
    assert.equal(r.code, 0, `${lang}: ${JSON.stringify(r)} ${w.logs.slice(-5).join(" | ")}`);
    assert.match(r.out, want, lang);
  }
});
