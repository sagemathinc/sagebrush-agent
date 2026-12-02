// The person's command-line clients' side of the host's browser channel (listener.mjs's browser path, Noise IK over
// ws, the record an sb.browser-session.v1 signed by the person's device): the config, the --to address, the
// handshake, and a streams-mode session over it (channel/streams.mjs, role "client"). `eval` (eval.mjs) uses it.
//
// - The config (auth's `fleet dev-init`; default ~/.config/sagebrush/client.json) must be a regular file of this user,
//   mode 0600, or it is refused. It is one JSON object; the fields assumed (the fixtures' names):
//     aud            the audience, e.g. "https://dev.sagebrush.space" (the Origin is its channel origin, CHANNEL_ORIGINS)
//     fleet, host    ids; agent: an id, needed only by an agent-scope session (a host-scope one names none)
//     host_enc_key   the host's X25519 key (its certificate's enc_key), base64url, 32 bytes
//     host_gen       the grant's generation (the host refuses another)
//     device         { id, seed }: the signing device (signer kind "device", ed25519); seed: 32 bytes, 64 hex digits
//                    or base64url. Never printed.
//     chain_seq      optional (0): the chain position the device is enrolled at
//     account_origins_manifest_sha256, exceptions_sha256: optional base64url (32 zero bytes)
//     origin         optional: the Origin header, when the aud's channel origin isn't the one
// - The record: a fresh app X25519 key per run, browser_gen = Date.now(), valid an hour, suite chachapoly, resume_n 0
//   (no resume: a dropped transport ends the client's session). A streams record says its mode and scope
//   (core sessionScope): { mode: "streams", scope: "host" } names no agent, and the open's query carries
//   agent = "@host" (HOST_SCOPE_KEY) in its place; { mode: "streams", scope: "agent" } names the config's agent.
// - The host answers message 2 with its committed values, or { refused } for a stale resume; any other refusal is the
//   socket closing before message 2 (1008), the same from outside whatever the reason.

import fs from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import WebSocket from "ws";
import { b64, isId, keyFromSeed, newId, seal, unb64 } from "../index.mjs";
import { prologueBytes } from "../channel/accept.mjs";
import { initiator, x25519Generate } from "../channel/noise.mjs";
import { streams } from "../channel/streams.mjs";
import { HOST_SCOPE_KEY } from "../core/verify.mjs";
import { BROWSER_PATH, CHANNEL_ORIGINS, wsSink } from "../host/listener.mjs";

export const TO_DEFAULT = "127.0.0.1:7780";
export const configPath = (home = homedir()) => join(home, ".config", "sagebrush", "client.json");
const SUITE = "chachapoly";
const RECORD_MS = 3_600_000;
const fail = (message, code = "client") => { throw Object.assign(new Error(message), { code }); };

/** The client config at `path`: checked (a regular file of this user, 0600) and parsed. Errors never carry the key. */
export function readConfig(path, { uid = process.getuid?.(), agent = true } = {}) {
  let st;
  try { st = fs.lstatSync(path); } catch { fail(`no client config at ${path} (auth's \`fleet dev-init\` writes it)`, "config"); }
  if (!st.isFile()) fail(`${path} isn't a regular file`, "config");
  if (uid !== undefined && st.uid !== uid) fail(`${path} isn't owned by this user`, "config");
  if ((st.mode & 0o777) !== 0o600) fail(`${path} is mode ${(st.mode & 0o777).toString(8).padStart(4, "0")}: it holds a device key, so it must be 0600 (chmod 600 ${path})`, "config");
  let c;
  try { c = JSON.parse(fs.readFileSync(path, "utf8")); } catch { fail(`${path} isn't JSON`, "config"); }
  return checkConfig(c, { agent });
}

/** The config's fields (see the header), checked; returns { ..., key } with the device's signing key. agent: whether
 *  the config must name an agent (false for a host-scope client; a present one is still checked). */
export function checkConfig(c, { agent = true } = {}) {
  const bad = (what) => fail(`the client config's ${what}`, "config");
  if (!c || typeof c !== "object" || Array.isArray(c)) bad("shape");
  if (typeof c.aud !== "string") bad("aud");
  for (const k of ["fleet", "host"]) if (!isId(c[k])) bad(k);
  if ((agent || c.agent !== undefined) && !isId(c.agent)) bad("agent");
  if (!Number.isSafeInteger(c.host_gen) || c.host_gen < 0) bad("host_gen");
  if (c.chain_seq !== undefined && !(Number.isSafeInteger(c.chain_seq) && c.chain_seq >= 0)) bad("chain_seq");
  if (!isId(c.device?.id) || typeof c.device?.seed !== "string") bad("device");
  let seed, hostKey;
  try { seed = /^[0-9a-fA-F]{64}$/.test(c.device.seed) ? Buffer.from(c.device.seed, "hex") : unb64(c.device.seed, 32); } catch { bad("device seed"); }
  try { hostKey = unb64(c.host_enc_key, 32); } catch { bad("host_enc_key"); }
  const hash = (k) => { if (c[k] === undefined) return b64(new Uint8Array(32)); try { unb64(c[k], 32); } catch { bad(k); } return c[k]; };
  const origin = c.origin ?? CHANNEL_ORIGINS[c.aud];
  if (typeof origin !== "string") bad("origin (no channel origin for this aud)");
  return { aud: c.aud, fleet: c.fleet, agent: c.agent ?? null, host: c.host, hostKey, host_gen: c.host_gen, chain_seq: c.chain_seq ?? 0, origin,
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
 * The handshake: open the browser path at `to` and complete Noise IK with a fresh record. o: { mode ("drive" or
 * "streams"), scope ("agent" or "host"), now }. Resolves { ws, cipher: { send, receive }, said (message 2's payload),
 * take(fn) } where take(fn) hands every later ws message (as bytes) to fn, those already arrived first: the host may
 * speak right after message 2 (a streams link's first ping), before the caller has attached anything. Rejects with
 * the refusal (code "refused" or "unreachable").
 */
export async function handshake(config, to = TO_DEFAULT, { mode = "drive", scope = "agent", now = Date.now } = {}) {
  const c = config.key ? config : checkConfig(config, { agent: scope === "agent" });
  if (scope === "agent" && !isId(c.agent)) fail("an agent-scope session needs the config's agent", "config");
  const app = x25519Generate();
  const t = now();
  const key = scope === "host" ? HOST_SCOPE_KEY : c.agent;
  const prologue = { fleet: c.fleet, aud: c.aud, session: newId(), host: c.host, agent: key, browser_gen: t, host_gen: c.host_gen, resume_n: 0 };
  // (a drive record says neither, as the legacy records; a streams record names both; host scope names no agent)
  const shape = mode === "drive" && scope === "agent" ? {} : { mode, scope };
  const record = seal("sb.browser-session.v1", { kind: "device", id: c.device, alg: "ed25519", key: c.key.key }, {
    fleet: c.fleet, aud: c.aud, at_ms: t, not_before_ms: t - 60_000, not_after_ms: t + RECORD_MS, session: prologue.session, host: c.host,
    ...(scope === "agent" ? { agent: c.agent } : {}), ...shape,
    browser_gen: t, host_gen: c.host_gen, chain_seq: c.chain_seq, app_session_pub: b64(app.raw),
    account_origins_manifest_sha256: c.manifest, exceptions_sha256: c.exceptions,
  }, c.key);
  const q = new URLSearchParams({ ...Object.fromEntries(Object.entries(prologue).map(([k, v]) => [k, String(v)])), suite: SUITE });
  const ws = new WebSocket(`ws://${parseTo(to)}${BROWSER_PATH}?${q}`, { headers: { origin: c.origin }, perMessageDeflate: false });
  ws.binaryType = "nodebuffer";
  // (one handler from the start: message 2, then everything after it queued until take())
  const early = [];
  let handler = null, m2wait = null, closedWith = null;
  ws.on("message", (d) => {
    const u = new Uint8Array(d);
    if (m2wait) { const w = m2wait; m2wait = null; w(u); } else if (handler) handler(u); else early.push(u);
  });
  ws.on("close", (code) => { closedWith = code; if (m2wait) { const w = m2wait; m2wait = null; w({ closed: code }); } });
  await new Promise((resolve, reject) => {
    ws.once("open", resolve);
    ws.once("unexpected-response", (_req, res) => reject(Object.assign(new Error(`the host refused the open (HTTP ${res.statusCode}): the path, the Origin (${c.origin}) or the query`), { code: "refused" })));
    ws.once("error", (e) => reject(Object.assign(new Error(`can't reach ${to}: ${e.code ?? e.message}`), { code: "unreachable" })));
  });
  ws.on("error", () => {});
  const I = initiator({ s: app, rs: c.hostKey, prologue: prologueBytes(prologue), suite: SUITE });
  const m2 = await new Promise((resolve) => { if (closedWith !== null) resolve({ closed: closedWith }); else { m2wait = resolve; ws.send(I.writeMessage1(record)); } });
  if (m2.closed !== undefined) {
    // (every refusal before message 2 looks the same from outside: name what it can be)
    const why = scope === "host"
      ? "the host's grant without host_engine (or its allowHostScope off), a stale host_gen"
      : "the agent not active there or without the browser right, a stale host_gen";
    fail(`the host refused the session (close ${m2.closed}): ${why} (the config's is ${c.host_gen}; the grant's generation may have moved), or the device not in the host's chain`, "refused");
  }
  const i2 = I.readMessage2(m2);
  let said = null;
  try { said = JSON.parse(new TextDecoder().decode(i2.payload)); } catch { /* (no payload to read) */ }
  if (said?.refused) { ws.close(); fail(`the host refused the session: ${said.refused}`, "refused"); }
  return {
    ws, said, cipher: { send: i2.send, receive: i2.receive },
    take(fn) { handler = fn; for (const u of early.splice(0)) fn(u); },
  };
}

/**
 * A streams-mode session (channel/streams.mjs, role "client") over one handshake. o: handshake's, scope "host" by
 * default. Resolves { session (its open(type, meta)), close() }. The transport's end ends the session at once (no
 * resume here), so every stream on it ends.
 */
export async function openStreams(config, to = TO_DEFAULT, { scope = "host", now = Date.now, streamsOpts = {} } = {}) {
  const h = await handshake(config, to, { mode: "streams", scope, now });
  const session = streams({ role: "client", ...streamsOpts });
  const l = session.attach({ cipher: h.cipher, sink: wsSink(h.ws) });
  h.take((ct) => l.deliver(ct));
  h.ws.on("close", () => session.close("closed"));
  if (h.ws.readyState !== WebSocket.OPEN) session.close("closed");
  return {
    session,
    close() { session.close("closed"); try { h.ws.close(1000); } catch { /* (gone) */ } },
  };
}
