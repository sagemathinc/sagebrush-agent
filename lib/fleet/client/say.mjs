// `sagebrush-agent say`: the person's chat with an agent on their user-mode host, over the channel a browser uses
// (listener.mjs's browser path, Noise IK, M0's framing: one JSON object per transport message; the host's side is
// channel-inbox.mjs attachChat). A development client for M0, and the base `--ui` builds on (openChannel).
//
//   sagebrush-agent say [--config <file>] [--to <host:port>] [--thread <id>] [--json] [<text>]
//
// - <text>: one message; the replies printed as they arrive; exit 0 at turn_ended, 1 at turn_failed or a refusal.
//   No <text>: a prompt, one message per line, all over one channel (no resume when it drops); at the input's end, it
//   waits for what the host still owes (each message's answer and receipt, the turn's end), then exits 0.
// - --json: the host's lines as they are, one per line ({"type":"accepted"|"refused"|"receipt"|"reply"|"turn_ended"|
//   "turn_failed"|...}); the client's own errors as {"type":"cli_error","message"}. Without it: the reply text, one
//   status line for the receipt and one for the turn's end.
// - --to: 127.0.0.1:7780 by default; always ws:// (the way in ends any TLS; Noise is the protection).
// - The config (auth's `fleet dev-init`; default ~/.config/sagebrush/client.json) must be a regular file of this user,
//   mode 0600, or it is refused. It is one JSON object; the fields assumed (the fixtures' names):
//     aud            the audience, e.g. "https://dev.sagebrush.space" (the Origin is its channel origin, CHANNEL_ORIGINS)
//     fleet, agent   ids
//     host           the host's id
//     host_enc_key   the host's X25519 key (its certificate's enc_key), base64url, 32 bytes
//     host_gen       the grant's generation (the host refuses another; M0 never bumps it)
//     device         { id, seed }: the signing device (signer kind "device", ed25519); seed: 32 bytes, 64 hex digits
//                    or base64url. Never printed.
//     chain_seq      optional (0): the chain position the device is enrolled at
//     account_origins_manifest_sha256, exceptions_sha256: optional base64url (32 zero bytes)
//     origin         optional: the Origin header, when the aud's channel origin isn't the one
// - The session record: sb.browser-session.v1, signed by the device, a fresh app X25519 key per run, browser_gen =
//   Date.now(), valid an hour; suite chachapoly; resume_n 0.
// - Three-client rule (claude, codex, opencode): n/a because this talks only to the host's channel; the agent's CLI is
//   the host's business, behind the inbox.

import fs from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import WebSocket from "ws";
import { b64, isId, keyFromSeed, newId, seal, unb64 } from "../index.mjs";
import { prologueBytes } from "../channel/accept.mjs";
import { initiator, x25519Generate } from "../channel/noise.mjs";
import { BROWSER_PATH, CHANNEL_ORIGINS } from "../host/listener.mjs";

export const TO_DEFAULT = "127.0.0.1:7780";
export const configPath = (home = homedir()) => join(home, ".config", "sagebrush", "client.json");
const EMPTY = new Uint8Array(0);
const SUITE = "chachapoly";
const RECORD_MS = 3_600_000;
const fail = (message, code = "say") => { throw Object.assign(new Error(message), { code }); };

/** The client config at `path`: checked (a regular file of this user, 0600) and parsed. Errors never carry the key. */
export function readConfig(path, { uid = process.getuid?.() } = {}) {
  let st;
  try { st = fs.lstatSync(path); } catch { fail(`no client config at ${path} (auth's \`fleet dev-init\` writes it)`, "config"); }
  if (!st.isFile()) fail(`${path} isn't a regular file`, "config");
  if (uid !== undefined && st.uid !== uid) fail(`${path} isn't owned by this user`, "config");
  if ((st.mode & 0o777) !== 0o600) fail(`${path} is mode ${(st.mode & 0o777).toString(8).padStart(4, "0")}: it holds a device key, so it must be 0600 (chmod 600 ${path})`, "config");
  let c;
  try { c = JSON.parse(fs.readFileSync(path, "utf8")); } catch { fail(`${path} isn't JSON`, "config"); }
  return checkConfig(c);
}

/** The config's fields (see the header), checked; returns { ..., key } with the device's signing key. */
export function checkConfig(c) {
  const bad = (what) => fail(`the client config's ${what}`, "config");
  if (!c || typeof c !== "object" || Array.isArray(c)) bad("shape");
  if (typeof c.aud !== "string") bad("aud");
  for (const k of ["fleet", "agent", "host"]) if (!isId(c[k])) bad(k);
  if (!Number.isSafeInteger(c.host_gen) || c.host_gen < 0) bad("host_gen");
  if (c.chain_seq !== undefined && !(Number.isSafeInteger(c.chain_seq) && c.chain_seq >= 0)) bad("chain_seq");
  if (!isId(c.device?.id) || typeof c.device?.seed !== "string") bad("device");
  let seed, hostKey;
  try { seed = /^[0-9a-fA-F]{64}$/.test(c.device.seed) ? Buffer.from(c.device.seed, "hex") : unb64(c.device.seed, 32); } catch { bad("device seed"); }
  try { hostKey = unb64(c.host_enc_key, 32); } catch { bad("host_enc_key"); }
  const hash = (k) => { if (c[k] === undefined) return b64(new Uint8Array(32)); try { unb64(c[k], 32); } catch { bad(k); } return c[k]; };
  const origin = c.origin ?? CHANNEL_ORIGINS[c.aud];
  if (typeof origin !== "string") bad("origin (no channel origin for this aud)");
  return { aud: c.aud, fleet: c.fleet, agent: c.agent, host: c.host, hostKey, host_gen: c.host_gen, chain_seq: c.chain_seq ?? 0, origin,
    manifest: hash("account_origins_manifest_sha256"), exceptions: hash("exceptions_sha256"), device: c.device.id, key: keyFromSeed(seed) };
}

/** `--to`: "host:port", "[v6]:port", or a host alone (port 7780). */
export function parseTo(to = TO_DEFAULT) {
  const m = /^(?:\[([0-9a-fA-F:.]+)\]|([A-Za-z0-9.-]+))(?::([0-9]{1,5}))?$/.exec(to);
  const port = Number(m?.[3] ?? 7780);
  if (!m || !(port >= 1 && port <= 65535)) fail(`--to: "${to}" isn't host:port`);
  return m[1] ? `[${m[1]}]:${port}` : `${m[2]}:${port}`;
}

/**
 * Open the channel to `config`'s agent (checkConfig's or readConfig's) at `to`. Resolves { send({ thread, body }),
 * messages (an async iterator of the host's parsed lines; it ends when the channel closes), close() }, or rejects with
 * the open's refusal.
 */
export async function openChannel(config, to = TO_DEFAULT, { now = Date.now } = {}) {
  const c = config.key ? config : checkConfig(config);
  const app = x25519Generate();
  const t = now();
  const prologue = { fleet: c.fleet, aud: c.aud, session: newId(), host: c.host, agent: c.agent, browser_gen: t, host_gen: c.host_gen, resume_n: 0 };
  const record = seal("sb.browser-session.v1", { kind: "device", id: c.device, alg: "ed25519", key: c.key.key }, {
    fleet: c.fleet, aud: c.aud, at_ms: t, not_before_ms: t - 60_000, not_after_ms: t + RECORD_MS, session: prologue.session, host: c.host, agent: c.agent,
    browser_gen: t, host_gen: c.host_gen, chain_seq: c.chain_seq, app_session_pub: b64(app.raw),
    account_origins_manifest_sha256: c.manifest, exceptions_sha256: c.exceptions,
  }, c.key);
  const q = new URLSearchParams({ ...Object.fromEntries(Object.entries(prologue).map(([k, v]) => [k, String(v)])), suite: SUITE });
  const ws = new WebSocket(`ws://${parseTo(to)}${BROWSER_PATH}?${q}`, { headers: { origin: c.origin }, perMessageDeflate: false });
  ws.binaryType = "nodebuffer";
  await new Promise((resolve, reject) => {
    ws.once("open", resolve);
    ws.once("unexpected-response", (_req, res) => reject(Object.assign(new Error(`the host refused the open (HTTP ${res.statusCode}): the path, the Origin (${c.origin}) or the query`), { code: "refused" })));
    ws.once("error", (e) => reject(Object.assign(new Error(`can't reach ${to}: ${e.code ?? e.message}`), { code: "unreachable" })));
  });
  const I = initiator({ s: app, rs: c.hostKey, prologue: prologueBytes(prologue), suite: SUITE });
  ws.send(I.writeMessage1(record));
  const m2 = await new Promise((resolve) => {
    ws.once("message", (d) => resolve(new Uint8Array(d)));
    ws.once("close", (code) => resolve({ closed: code }));
  });
  if (m2.closed !== undefined) {
    // (every refusal before message 2 looks the same from outside: name what it can be)
    fail(`the host refused the session (close ${m2.closed}): a stale host_gen (the config's is ${c.host_gen}; the grant's generation may have moved), the agent not active there or without the browser right, or the device not in the host's chain`, "refused");
  }
  const i2 = I.readMessage2(m2);
  const said = JSON.parse(new TextDecoder().decode(i2.payload));
  if (said.refused) { ws.close(); fail(`the host refused the session: ${said.refused}`, "refused"); }

  // (the host's lines, queued until read; the iterator ends at the close)
  const queue = [], waiters = [];
  let ended = false;
  const push = (v) => { const w = waiters.shift(); if (w) w({ value: v, done: false }); else queue.push(v); };
  const end = () => { ended = true; for (const w of waiters.splice(0)) w({ value: undefined, done: true }); };
  ws.on("message", (d) => {
    let line;
    try { line = JSON.parse(new TextDecoder().decode(i2.receive.decrypt(EMPTY, new Uint8Array(d)))); } catch {
      push({ type: "cli_error", message: "a message from the host didn't decrypt or isn't JSON: the channel is closed" });
      ws.close(1008);
      return;
    }
    push(line);
  });
  ws.on("close", end);
  ws.on("error", () => {});
  return {
    send({ thread = "local", body }) {
      if (ws.readyState !== WebSocket.OPEN) fail("the channel is closed");
      ws.send(i2.send.encrypt(EMPTY, new TextEncoder().encode(JSON.stringify({ thread, body }))));
    },
    messages: {
      [Symbol.asyncIterator]() { return this; },
      next() {
        if (queue.length) return Promise.resolve({ value: queue.shift(), done: false });
        if (ended) return Promise.resolve({ value: undefined, done: true });
        return new Promise((r) => { waiters.push(r); });
      },
      return() { ws.close(); return Promise.resolve({ value: undefined, done: true }); },
    },
    close() { ws.close(1000); },
  };
}

/** One host line in the person's words (without --json), or null when it says nothing to them. */
function show(m) {
  if (m.type === "reply") return typeof m.text === "string" ? m.text : "";
  if (m.type === "receipt") return m.state === "delivered" ? "[delivered]" : "[refused by the host]";
  if (m.type === "refused") return m.reason !== undefined ? `[refused: ${m.reason}]` : "[refused by the host]";
  if (m.type === "turn_ended") return "[turn ended]";
  if (m.type === "turn_failed") return `[turn failed: ${m.reason ?? "?"}]`;
  if (m.type === "reply_truncated") return "[a reply too long for the channel]";
  if (m.type === "cli_error") return `error: ${m.message}`;
  return null;
}

const USAGE = "usage: sagebrush-agent say [--config <file>] [--to <host:port>] [--thread <id>] [--json] [<text>]";

/** The command. io: { stdout, stderr, stdin, home } (tests). Returns the exit code. */
export async function main(argv, { stdout = process.stdout, stderr = process.stderr, stdin = process.stdin, home = homedir() } = {}) {
  const o = { config: null, to: TO_DEFAULT, thread: "local", json: false };
  const words = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") o.json = true;
    else if (["--config", "--to", "--thread"].includes(a)) { if (i + 1 >= argv.length) { stderr.write(`${USAGE}\n`); return 2; } o[a.slice(2)] = argv[++i]; }
    else if (a.startsWith("--")) { stderr.write(`${USAGE}\n`); return 2; }
    else words.push(a);
  }
  const out = (m) => {
    if (o.json) { stdout.write(`${JSON.stringify(m)}\n`); return; }
    const s = show(m);
    if (s !== null) (m.type === "cli_error" ? stderr : stdout).write(`${s}\n`);
  };
  let ch;
  try { ch = await openChannel(readConfig(o.config ?? configPath(home)), o.to); } catch (e) { out({ type: "cli_error", message: e.message }); return 1; }
  if (words.length > 0) {
    // (one message: done at its turn's end, or at a refusal. The receipt is polled on the host, so it may come after
    //  the turn's end: the end waits for it)
    let seq = null, receipt = false, end = null;
    try { ch.send({ thread: o.thread, body: words.join(" ") }); } catch (e) { out({ type: "cli_error", message: e.message }); return 1; }
    for await (const m of ch.messages) {
      out(m);
      if (m.type === "accepted") seq = m.seq;
      if (m.type === "receipt") { if (m.state === "refused") { ch.close(); return 1; } receipt = true; }
      if (m.type === "turn_ended") end = 0;
      if (m.type === "turn_failed") end = 1;
      if (end !== null && receipt) { ch.close(); return end; }
      const refused = m.type === "refused" && (m.seq === undefined || m.seq === seq);
      if (refused || m.type === "cli_error") { ch.close(); return 1; }
    }
    out({ type: "cli_error", message: "the channel closed before the turn ended" });
    return 1;
  }
  // (the prompt: each line a message, the replies printed as they come. At the input's end, what the host still owes
  //  is awaited: an answer to each message, a receipt for each accepted one, and a turn's end after the last delivered
  //  message's acceptance and after the last reply; the receipt may come after its turn's end)
  let unanswered = 0, settle = null, n = 0, lastEnd = -1, lastReply = -1, lastDelivered = -1;
  const accepted = new Map(); // (seq -> its line's index, until its receipt)
  const settled = () => unanswered === 0 && accepted.size === 0 && (lastDelivered === -1 || (lastEnd > lastDelivered && lastEnd > lastReply));
  const printing = (async () => {
    for await (const m of ch.messages) {
      out(m);
      n++;
      if (m.type === "accepted") { unanswered--; accepted.set(m.seq, n); }
      else if (m.type === "refused" && m.seq === undefined) unanswered--;
      else if (m.type === "receipt") { if (m.state === "delivered") lastDelivered = Math.max(lastDelivered, accepted.get(m.seq) ?? -1); accepted.delete(m.seq); }
      else if (m.type === "reply") lastReply = n;
      else if (m.type === "turn_ended" || m.type === "turn_failed") lastEnd = n;
      if (settle && settled()) settle();
    }
    settle?.();
  })();
  const rl = createInterface({ input: stdin, terminal: false });
  for await (const line of rl) {
    if (line.trim() === "") continue;
    try { ch.send({ thread: o.thread, body: line }); unanswered++; } catch (e) { out({ type: "cli_error", message: e.message }); break; }
  }
  if (!settled()) await new Promise((r) => { settle = r; });
  ch.close();
  await printing;
  return 0;
}
