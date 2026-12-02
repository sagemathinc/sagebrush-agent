// `sagebrush-agent eval`: run one piece of code on the person's host's notebook kernel, over the host's browser channel
// (channel.mjs: a streams-mode, host-scope session, the open's agent "@host"), and print its output.
//
//   sagebrush-agent eval [--config <file>] [--to <host:port>] --lang sage|python|magma|matlab [--json] "<code>"
//
// - Exit 0 when the run's outcome is "ok"; 1 for an error outcome, a refusal (the session's or the open's), or a
//   transport that ends first; 2 for a usage error.
// - The kernel stream: channel/streams.mjs open("kernel", { lang }), which the host's dispatch admits only in host
//   scope, with the grant's host_engine on and the signer still a live owner (dispatch.mjs decideOpen). Each stream
//   message, both ways, is exactly ONE JSON message of the sagebrush local gateway's protocol (sagebrush's
//   src/gateway-fd.ts and src/local-gateway.ts), UTF-8, no newline; the host's provider carries each as one line of the
//   gateway's fd 3 and ends the stream when the gateway closes ("done" for its close 1000, else "error").
// - The gateway exchange for one evaluation (as test/gateway-fd.test.ts's page):
//     -> {jsonrpc:"2.0", id:"h1", method:"hello", params:{protocol:1, purpose:"kernel", jwk, jkt}}  (a fresh EC P-256
//        page key per run; jkt its RFC 7638 thumbprint)
//     <- {jsonrpc, id:"h1", result:{protocol:1, purpose:"kernel", via, token, nonce, limits:{frame}}} (or {error})
//     -> {id:"t<n>", rpc, ref, auth:"DPoP <token>", dpop, accept, body?}, in turn:
//          g.bind   ref {}                       body "{}"                                      -> 200 {binding, epoch}
//          g.run    ref {b}                      body {request:"r1", epoch, payload:{code, mode}} -> 202
//          g.events ref {b, r:"r1", after:0}     accept text/event-stream                       -> 200 head, then
//        {id, chunk:"id: <seq>\ndata: <event>\n\n"}... {id, end:true} after the "terminal" event
//     <- {id, status, headers, body}; dpop: a DPoP proof (RFC 9449; ES256 by the page key; htm and htu the gateway's
//        synthetic route, SYNTHETIC_BASE + the path rebuilt from ref; ath the token's SHA-256; the nonce the latest
//        answer's dpop-nonce header, the hello's first). A 401 use_dpop_nonce is retried once with the answer's nonce.
// - The events: "stream" text printed as it arrives (stdout to stdout, stderr to stderr: an error's traceback is on
//   stderr), "display" as its text/plain, "terminal" ends the run with its outcome ({status: "ok" | "error" |
//   "stopped" | "refused", reason?}). --json: each event as it came, one per line, and the client's own errors as
//   {"type":"cli_error","message"}.
// - The client never interprets the code: --lang is the gateway's mode, and the code goes as given.
// - Three-client rule (claude, codex, opencode): n/a because the kernel path runs no agent CLI.

import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { homedir } from "node:os";
import { REFUSE_REASONS } from "../channel/frames.mjs";
import { configPath, openStreams, readConfig, TO_DEFAULT } from "./channel.mjs";

export const LANGS = Object.freeze(["sage", "python", "magma", "matlab"]);
/** The gateway's synthetic URL base (local-gateway.ts SYNTHETIC_BASE): every proof's htu is under it. */
export const SYNTHETIC_BASE = "https://local.sagebrush.invalid/api/compute/v1";
/** The rpcs this client sends: method and path, from local-gateway.ts's table. */
export const ROUTES = Object.freeze({
  "g.bind": { method: "POST", path: () => "/bindings" },
  "g.run": { method: "POST", path: (r) => `/bindings/${r.b}/runs` },
  "g.events": { method: "GET", path: (r) => `/bindings/${r.b}/runs/${r.r}/events` },
});
const STEP_MS = 60_000; // (the hello and each answer; a run's events take as long as the run)
const b64u = (b) => Buffer.from(b).toString("base64url");
const fail = (message, code = "eval") => { throw Object.assign(new Error(message), { code }); };

/** A fresh page key: { jwk (public: kty, crv, x, y), jkt (RFC 7638 thumbprint), privateKey }. */
export function pageKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const j = publicKey.export({ format: "jwk" });
  const jwk = { kty: "EC", crv: "P-256", x: j.x, y: j.y };
  return { jwk, jkt: thumbprint(jwk), privateKey };
}

/** RFC 7638: SHA-256 of the required members in lexicographic order, no whitespace; base64url. */
export const thumbprint = (jwk) => b64u(createHash("sha256").update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest());

/** A DPoP proof (RFC 9449) for one request: ES256 by the page key, IEEE P1363 signature. o: { key, rpc, ref, token,
 *  nonce, now (ms), jti }. */
export function dpopProof({ key, rpc, ref, token, nonce, now = Date.now(), jti = b64u(randomBytes(24)) }) {
  const row = ROUTES[rpc];
  if (!row) fail(`no route for ${rpc}`);
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: key.jwk };
  const claims = { jti, htm: row.method, htu: SYNTHETIC_BASE + row.path(ref), iat: Math.floor(now / 1000), ath: b64u(createHash("sha256").update(token).digest()),
    ...(typeof nonce === "string" ? { nonce } : {}) };
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
  return `${input}.${b64u(sign("sha256", Buffer.from(input), { key: key.privateKey, dsaEncoding: "ieee-p1363" }))}`;
}

/** The run's events in a chunk's SSE text: each "data:" line's JSON. */
export function chunkEvents(text) {
  const out = [];
  for (const line of String(text).split("\n")) if (line.startsWith("data:")) out.push(JSON.parse(line.slice(5)));
  return out;
}

/** An open's refusal (the streams refuse reason) in the person's words. */
export function refusalText(reason) {
  switch (reason) {
    case "engine-off": return "the host refused the kernel: its grant doesn't turn host_engine on (or the host's allowHostScope is off)";
    case "no-engine-right": return "the host refused the kernel: this session has no engine right (host scope, by a live owner device)";
    case "unknown-type": return "the host serves no kernel streams (no kernel provider there)";
    case "limit": return "the host refused the kernel: too many open streams";
    default: return `the host refused the kernel (${reason ?? "forbidden"})`;
  }
}

/**
 * The page's side of the gateway over one kernel stream. Resolves { request(rpc, ref, body?), events(id) } after the
 * hello, where request resolves the answer ({ id, status, headers, body (parsed) }) and events(id) iterates that
 * request's later messages (chunks, end, streamError). Rejects with the hello's error.
 */
export async function gatewayPage(stream, { key = pageKey(), stepMs = STEP_MS, now = Date.now } = {}) {
  const waiting = new Map(); // id -> resolve (the answer)
  const subs = new Map(); // id -> { items, wake } (after the answer)
  let ended = null;
  const send = (m) => stream.send(new TextEncoder().encode(JSON.stringify(m)));
  const reading = (async () => {
    for await (const bytes of stream) {
      let m;
      try { m = JSON.parse(new TextDecoder().decode(bytes)); } catch { ended = "a kernel message that isn't JSON"; break; }
      if (m && typeof m === "object" && "close" in m && !("id" in m)) { ended = `the kernel closed (${m.close}${m.reason ? `: ${m.reason}` : ""})`; break; }
      const id = m?.id;
      if (waiting.has(id) && ("status" in m || "result" in m || "error" in m)) { const w = waiting.get(id); waiting.delete(id); w(m); continue; }
      const s = subs.get(id);
      if (s) { s.items.push(m); s.wake?.(); }
    }
    ended ??= "the kernel stream ended";
    for (const w of waiting.values()) w(null);
    waiting.clear();
    for (const s of subs.values()) s.wake?.();
  })();
  reading.catch(() => {});
  const answer = (id) => new Promise((resolve, reject) => {
    if (ended) return reject(new Error(ended));
    const t = setTimeout(() => { waiting.delete(id); reject(new Error(`no answer to ${id} within ${stepMs / 1000} s`)); }, stepMs);
    t.unref?.();
    waiting.set(id, (m) => { clearTimeout(t); if (m === null) reject(new Error(ended)); else resolve(m); });
  });

  const hello = answer("h1");
  await send({ jsonrpc: "2.0", id: "h1", method: "hello", params: { protocol: 1, purpose: "kernel", jwk: key.jwk, jkt: key.jkt } });
  const h = await hello;
  if (!h.result) fail(`the kernel refused the hello: ${h.error?.message ?? "no reason given"}`);
  const token = h.result.token;
  let nonce = h.result.nonce, n = 0;
  const request = async (rpc, ref, body, { retry = true } = {}) => {
    const id = `t${++n}`;
    const frame = { id, rpc, ref, auth: `DPoP ${token}`, dpop: dpopProof({ key, rpc, ref, token, nonce, now: now() }), accept: rpc === "g.events" ? "text/event-stream" : "application/json" };
    if (body !== undefined) frame.body = JSON.stringify(body);
    if (rpc === "g.events") subs.set(id, { items: [], wake: null });
    const p = answer(id);
    await send(frame);
    const a = await p;
    const nn = a.headers?.["dpop-nonce"] ?? a.headers?.["DPoP-Nonce"];
    if (typeof nn === "string") nonce = nn;
    let parsed = a.body;
    if (typeof a.body === "string" && a.body) { try { parsed = JSON.parse(a.body); } catch { /* (not JSON: as sent) */ } }
    if (a.status === 401 && parsed?.error === "use_dpop_nonce" && retry) { subs.delete(id); return request(rpc, ref, body, { retry: false }); }
    return { id, status: a.status, headers: a.headers ?? {}, body: parsed };
  };
  async function* events(id) {
    const s = subs.get(id);
    for (;;) {
      if (s.items.length) { yield s.items.shift(); continue; }
      if (ended) return;
      await new Promise((r) => { s.wake = r; });
      s.wake = null;
    }
  }
  return { request, events, get ended() { return ended; } };
}

/** One evaluation on an open kernel stream: bind, run, the events to the terminal. Calls onEvent(event) for each run
 *  event. Resolves the terminal outcome. */
export async function evaluate(stream, { code, lang, onEvent = () => {}, ...o }) {
  const page = await gatewayPage(stream, o);
  const bad = (what, a) => fail(`${what}: ${a.status} ${typeof a.body === "object" ? JSON.stringify(a.body) : String(a.body ?? "")}`.slice(0, 400));
  const bind = await page.request("g.bind", {}, {});
  if (bind.status !== 200 || typeof bind.body?.binding !== "string") bad("the kernel's bind", bind);
  const b = bind.body.binding, epoch = bind.body.epoch ?? 1;
  const run = await page.request("g.run", { b }, { request: "r1", epoch, payload: { code, mode: lang } });
  if (!(run.status >= 200 && run.status < 300)) bad("the run", run);
  const ev = await page.request("g.events", { b, r: "r1", after: 0 });
  if (ev.status !== 200) bad("the run's events", ev);
  let outcome = null;
  for await (const m of page.events(ev.id)) {
    if (typeof m.chunk === "string") {
      for (const e of chunkEvents(m.chunk)) { onEvent(e); if (e.type === "terminal") outcome = e.outcome ?? { status: "error" }; }
    } else if (m.end === true) break;
    else if (m.streamError) fail(`the run's events ended early (${m.streamError})`);
  }
  if (!outcome) fail(`the run's events ended before its outcome (${page.ended ?? "no terminal event"})`);
  return outcome;
}

const USAGE = "usage: sagebrush-agent eval [--config <file>] [--to <host:port>] --lang sage|python|magma|matlab [--json] \"<code>\"";

/** The command. io: { stdout, stderr, home, open (tests: openStreams's stand-in) }. Returns the exit code. */
export async function main(argv, { stdout = process.stdout, stderr = process.stderr, home = homedir(), open = openStreams } = {}) {
  const o = { config: null, to: TO_DEFAULT, lang: null, json: false };
  const words = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") o.json = true;
    else if (["--config", "--to", "--lang"].includes(a)) { if (i + 1 >= argv.length) { stderr.write(`${USAGE}\n`); return 2; } o[a.slice(2)] = argv[++i]; }
    else if (a === "--") { words.push(...argv.slice(i + 1)); break; }
    else if (a.startsWith("--")) { stderr.write(`${USAGE}\n`); return 2; }
    else words.push(a);
  }
  if (!LANGS.includes(o.lang) || words.length === 0) { stderr.write(`${USAGE}\n`); return 2; }
  const code = words.join(" ");
  const cliError = (message) => { if (o.json) stdout.write(`${JSON.stringify({ type: "cli_error", message })}\n`); else stderr.write(`error: ${message}\n`); return 1; };
  let lastNl = true;
  const write = (to, s) => { if (s) { to.write(s); lastNl = s.endsWith("\n"); } };
  const onEvent = (e) => {
    if (o.json) { stdout.write(`${JSON.stringify(e)}\n`); return; }
    if (e.type === "stream") write(e.name === "stderr" ? stderr : stdout, String(e.text ?? ""));
    else if (e.type === "display") {
      const t = e.data?.["text/plain"];
      if (typeof t === "string") write(stdout, t.endsWith("\n") ? t : `${t}\n`);
    }
  };

  let ch;
  try { ch = await open(readConfig(o.config ?? configPath(home), { agent: false }), o.to); } catch (e) { return cliError(e.message); }
  try {
    let st;
    try { st = await ch.session.open("kernel", { lang: o.lang }); } catch (e) {
      return cliError(REFUSE_REASONS.includes(e?.code) ? refusalText(e.code) : `the session ended before the kernel opened (${e?.code ?? e?.message})`);
    }
    const outcome = await evaluate(st, { code, lang: o.lang, onEvent });
    st.close("done");
    if (outcome.status === "ok") return 0;
    if (!o.json && outcome.status !== "error") {
      if (!lastNl) stderr.write("\n");
      stderr.write(`[the run ${outcome.status}${outcome.reason ? `: ${outcome.reason}` : ""}]\n`);
    }
    return 1;
  } catch (e) {
    return cliError(e.message);
  } finally {
    ch.close();
  }
}
