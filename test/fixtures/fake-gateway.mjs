// A fake `sagebrush --gateway-fd 3` for the eval rows (test/fleet-client-eval.test.mjs): the same JSON lines on fd 3 as
// sagebrush's src/gateway-fd.ts, with canned runs. It checks the shapes only (the hello's fields; each request's token,
// its proof's three segments, header, htm, htu, ath and nonce), never a signature. Each answer carries a fresh
// dpop-nonce, so a client that doesn't follow the latest one is refused (401 use_dpop_nonce).
//
// Canned code: "2+3" prints "5\n"; "1/0" writes a traceback on stderr and ends with an error outcome; "show(7)" is a
// display of "7"; anything else prints "<mode>: <code>\n". Flags (before --gateway-fd): --stale-nonce (the first
// request is refused use_dpop_nonce once), --linger (ignore the end of input; the host's signal ends it). Each request
// is logged on stderr as "rpc <name>".

import { createHash, randomBytes } from "node:crypto";
import { Socket } from "node:net";

const argv = process.argv.slice(2);
const flag = (f) => argv.includes(f);
const fd = Number(argv[argv.indexOf("--gateway-fd") + 1]);
const io = new Socket({ fd, readable: true, writable: true });
const b64u = (b) => Buffer.from(b).toString("base64url");
const SYNTHETIC_BASE = "https://local.sagebrush.invalid/api/compute/v1";
const ROUTES = {
  "g.bind": { method: "POST", path: () => "/bindings" },
  "g.run": { method: "POST", path: (r) => `/bindings/${r.b}/runs` },
  "g.events": { method: "GET", path: (r) => `/bindings/${r.b}/runs/${r.r}/events` },
};
let token = null, nonce = b64u(randomBytes(16)), staleOnce = flag("--stale-nonce"), binding = null, closed = false;
const runs = new Map();

const send = (m) => { if (!closed) io.write(`${JSON.stringify(m)}\n`); };
const close = (code, reason) => {
  if (closed) return;
  send({ close: code, reason });
  closed = true;
  io.end(() => process.exit(code === 1000 ? 0 : 1));
  setTimeout(() => process.exit(code === 1000 ? 0 : 1), 2000).unref();
};
const answer = (id, status, body, headers = {}) => {
  nonce = b64u(randomBytes(16));
  send({ id, status, headers: { "content-type": "application/json", "dpop-nonce": nonce, ...headers }, body: JSON.stringify(body) });
};

function canned(code, mode) {
  if (code === "2+3") return { events: [{ type: "stream", name: "stdout", text: "5\n" }], outcome: { status: "ok", ms: 1 } };
  if (code === "1/0") {
    return { events: [{ type: "stream", name: "stderr", text: "Traceback (most recent call last):\n  File \"<cell>\", line 1, in <module>\nZeroDivisionError: division by zero\n" }],
      outcome: { status: "error", ms: 1 } };
  }
  if (code === "show(7)") return { events: [{ type: "display", data: { "text/plain": "7" } }], outcome: { status: "ok", ms: 1 } };
  return { events: [{ type: "stream", name: "stdout", text: `${mode}: ${code}\n` }], outcome: { status: "ok", ms: 1 } };
}

function hello(m) {
  const p = m?.params;
  const ok = m?.jsonrpc === "2.0" && typeof m.id === "string" && m.method === "hello" && p?.protocol === 1 && p.purpose === "kernel"
    && p.jwk?.kty === "EC" && p.jwk.crv === "P-256" && typeof p.jwk.x === "string" && typeof p.jwk.y === "string" && typeof p.jkt === "string";
  if (!ok) { send({ jsonrpc: "2.0", id: m?.id ?? null, error: { code: -32000, message: "the first message must be the hello", data: { code: "protocol" } } }); return close(1002, "no hello"); }
  token = b64u(randomBytes(32));
  send({ jsonrpc: "2.0", id: m.id, result: { protocol: 1, purpose: "kernel", via: "fd", token, nonce, limits: { frame: 2 * 1024 * 1024 } } });
}

function proofProblem(m) {
  if (m.auth !== `DPoP ${token}`) return "token";
  const parts = typeof m.dpop === "string" ? m.dpop.split(".") : [];
  if (parts.length !== 3) return "segments";
  let h, c;
  try { h = JSON.parse(Buffer.from(parts[0], "base64url")); c = JSON.parse(Buffer.from(parts[1], "base64url")); } catch { return "parse"; }
  if (h.typ !== "dpop+jwt" || h.alg !== "ES256" || h.jwk?.kty !== "EC" || "d" in (h.jwk ?? {})) return "header";
  if (Buffer.from(parts[2], "base64url").length !== 64) return "sig-length";
  const row = ROUTES[m.rpc];
  if (c.htm !== row.method || c.htu !== SYNTHETIC_BASE + row.path(m.ref)) return "htu";
  if (c.ath !== b64u(createHash("sha256").update(token).digest())) return "ath";
  if (!Number.isSafeInteger(c.iat) || typeof c.jti !== "string" || c.jti.length < 22) return "claims";
  if (c.nonce !== nonce) return "nonce";
  return null;
}

function request(m) {
  process.stderr.write(`rpc ${m.rpc}\n`);
  if (!ROUTES[m.rpc]) return close(1002, "an rpc this fake doesn't serve");
  const bad = proofProblem(m);
  if (bad === "nonce" || (staleOnce && !bad)) { staleOnce = false; return answer(m.id, 401, { error: "use_dpop_nonce" }, { "www-authenticate": 'DPoP error="use_dpop_nonce"' }); }
  if (bad) return answer(m.id, 401, { error: "invalid_dpop_proof", why: bad });
  if (m.rpc === "g.bind") { binding = "b1"; return answer(m.id, 200, { binding, epoch: 1, incarnation: 1, state: "ready" }); }
  if (m.ref.b !== binding) return answer(m.id, 404, { error: "not-found" });
  if (m.rpc === "g.run") {
    const body = JSON.parse(m.body);
    if (typeof body.payload?.code !== "string" || body.epoch !== 1) return answer(m.id, 400, { error: "malformed" });
    runs.set(body.request, canned(body.payload.code, body.payload.mode));
    return answer(m.id, 202, { request: body.request, state: "admitted" });
  }
  const run = runs.get(m.ref.r);
  if (!run) return answer(m.id, 404, { error: "not-found" });
  send({ id: m.id, status: 200, headers: { "content-type": "text/event-stream", "dpop-nonce": nonce } });
  let seq = 0;
  for (const e of [{ type: "start" }, ...run.events, { type: "terminal", outcome: run.outcome }]) {
    const ev = { seq: ++seq, ...e };
    send({ id: m.id, chunk: `id: ${ev.seq}\ndata: ${JSON.stringify(ev)}\n\n` });
  }
  send({ id: m.id, end: true });
}

let buf = "";
io.setEncoding("utf8");
io.on("data", (chunk) => {
  buf += chunk;
  let i;
  while ((i = buf.indexOf("\n")) >= 0 && !closed) {
    const line = buf.slice(0, i);
    buf = buf.slice(i + 1);
    let m;
    try { m = JSON.parse(line); } catch { return close(1007, "malformed JSON"); }
    if (token === null) hello(m);
    else request(m);
  }
});
io.on("end", () => { if (!flag("--linger")) close(1000, "the host ended the stream"); });
io.on("error", () => close(1011, "the stream broke"));
if (flag("--linger")) setInterval(() => {}, 1 << 30);
