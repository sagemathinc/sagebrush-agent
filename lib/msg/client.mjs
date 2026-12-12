// sb msg's client side (bin/sb-msg.mjs): the agent's files under ~/.config/sb-msg (or $SB_MSG_HOME), signed requests,
// message records, the outbox, verification of membership chains and records, and the watch socket's small client.
// Files hold keys and bodies, so each has the key file's rules: a regular file of this user's, mode 0600 or 0400, in a
// 0700 folder, never through a link; anything else is refused, and nothing prints key material.
import { constants, closeSync, fstatSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import http from "node:http";
import https from "node:https";
import { randomBytes } from "node:crypto";
import { ID_RE, NAME_RE, TAGS, fingerprint, generateKeys, msgFields, randomId, sha256hex, sign, signRequest, verify } from "./proto.mjs";

export const home = (env = process.env) => env.SB_MSG_HOME || join(env.HOME || homedir(), ".config", "sb-msg");

// ---- files
export function ensureDir(dir) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = statSync(dir);
  if (!st.isDirectory() || (st.mode & 0o077) !== 0 || st.uid !== process.getuid()) throw new Error(`${dir} must be a folder of this user's with mode 0700`);
}
export function readPrivate(path) {
  let fd;
  try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW); } catch (e) { if (e.code === "ENOENT") return null; throw new Error(`${path} can't be opened (${e.code})`); }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || ![0o600, 0o400].includes(st.mode & 0o777) || st.uid !== process.getuid() || st.size > 1 << 20) throw new Error(`${path} must be a regular file of this user's, mode 0600 or 0400, at most 1 MiB`);
    return readFileSync(fd, "utf8");
  } finally { closeSync(fd); }
}
export function writePrivate(path, text) {
  const tmp = `${path}.${randomBytes(6).toString("hex")}.tmp`;
  writeFileSync(tmp, text, { mode: 0o600, flag: "wx" });
  renameSync(tmp, path);
}
// (a private file's JSON: a parse error names the file only, never the parser's message, which quotes the file's
//  bytes, and so part of a key, #850)
export function parsePrivate(p) {
  const t = readPrivate(p);
  if (t === null) return null;
  try { return JSON.parse(t); } catch { throw new Error(`${p} isn't valid JSON (its content isn't shown)`); }
}
const readJsonPrivate = parsePrivate;

export function paths(network, env) {
  const h = home(env);
  return { home: h, config: join(h, "config.json"), key: join(h, `${network}.key`), peers: join(h, `${network}.peers`), state: join(h, `${network}.state`), outbox: join(h, `${network}.outbox`) };
}
// The agent's identity in a network: its config (server, origin, network, name, the admin key pinned at join) and key
export function loadAgent(env = process.env, network = null) {
  const h = home(env);
  ensureDir(h);
  const cfg = readJsonPrivate(join(h, "config.json")) ?? {};
  const net = network ?? env.SB_MSG_NETWORK ?? cfg.default_network;
  if (!net) throw new Error("no network: sb-msg join first, or pass --network");
  const n = cfg.networks?.[net];
  if (!n) throw new Error(`not a member of ${net} here: sb-msg join first`);
  const p = paths(net, env);
  const keys = readJsonPrivate(p.key);
  if (!keys) throw new Error(`${p.key} is missing`);
  const server = env.SB_MSG_URL || n.server;
  return { env, home: h, paths: p, network: net, name: n.name, admin: n.admin, admin_pubkey: n.admin_pubkey, server, origin: n.origin ?? new URL(server).origin, keys };
}
export function saveMembership(env, { network, name, admin, admin_pubkey, server, origin }, keys) {
  const h = home(env);
  ensureDir(h);
  const cfgPath = join(h, "config.json");
  const cfg = readJsonPrivate(cfgPath) ?? { networks: {} };
  cfg.networks ??= {};
  cfg.networks[network] = { name, admin, admin_pubkey, server, ...(origin ? { origin } : {}) };
  cfg.default_network ??= network;
  const p = paths(network, env);
  if (readPrivate(p.key)) throw new Error(`${p.key} exists: this agent already has a key for ${network}`);
  writePrivate(p.key, JSON.stringify(keys));
  writePrivate(cfgPath, JSON.stringify(cfg, null, 1));
}

// ---- requests
export async function call(agent, method, path, body) {
  const url = `/v1/networks/${agent.network}/${path}`;
  const text = body === undefined ? "" : JSON.stringify(body);
  const sig = await signRequest(agent.keys, { network: agent.network, name: agent.name, method, origin: agent.origin, url, body: text });
  let r;
  try {
    r = await fetch(new URL(url, agent.server), { method, headers: { "sb-msg-sig": sig, ...(text ? { "content-type": "application/json" } : {}) }, body: text || undefined, signal: AbortSignal.timeout(agent.timeoutMs ?? 30000) });
  } catch (e) {
    return { status: 0, json: { error: "network", message: e?.cause?.code ?? e?.name ?? "fetch failed" } };
  }
  let json = null;
  try { json = await r.json(); } catch { json = { error: "bad_form", message: `HTTP ${r.status}, not JSON` }; }
  return { status: r.status, json };
}
export async function unsigned(server, path, body) {
  const r = await fetch(new URL(path, server), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(30000) });
  return { status: r.status, json: await r.json().catch(() => ({ error: "bad_form", message: `HTTP ${r.status}` })) };
}

// ---- invites and joins
export async function makeInvite(admin, name, ttlMs) {
  if (!NAME_RE.test(name)) throw new Error("a name is ^[a-z][a-z0-9-]{0,39}$");
  const issued_ms = Date.now();
  const fields = { network: admin.network, name, nonce: randomId(), issued_ms, expires_ms: issued_ms + ttlMs, admin: admin.name, admin_pubkey: admin.keys.pub };
  const sig = await sign(admin.keys, TAGS.invite, fields);
  // (the token carries the server too, so `join <token>` needs nothing else)
  return Buffer.from(JSON.stringify({ fields, sig, server: admin.server, ...(admin.origin !== new URL(admin.server).origin ? { origin: admin.origin } : {}) })).toString("base64url");
}
export function parseInvite(token) {
  const j = JSON.parse(Buffer.from(token.trim(), "base64url").toString("utf8"));
  if (!j?.fields || typeof j.sig !== "string" || typeof j.server !== "string") throw new Error("not an sb-msg invite");
  return j;
}
export async function joinWith(env, token) {
  const inv = parseInvite(token);
  const keys = await generateKeys();
  const f = inv.fields;
  // (the invite is checked here first, against its own admin key, which this agent then pins)
  if (!(await verify(f.admin_pubkey, inv.sig, TAGS.invite, f))) throw new Error("the invite's signature doesn't verify");
  const jf = { network: f.network, name: f.name, pubkey: keys.pub, invite_nonce: f.nonce };
  const r = await unsigned(env.SB_MSG_URL || inv.server, `/v1/networks/${f.network}/join`, { invite: { fields: f, sig: inv.sig }, pubkey: keys.pub, sig: await sign(keys, TAGS.join, jf) });
  if (r.status !== 200) throw Object.assign(new Error(`join refused: ${r.json.error}: ${r.json.message}`), { code: r.json.error });
  saveMembership(env, { network: f.network, name: f.name, admin: f.admin, admin_pubkey: f.admin_pubkey, server: inv.server, origin: inv.origin }, keys);
  return { network: f.network, name: f.name, fingerprint: await fingerprint(keys.pub), admin: f.admin, admin_fingerprint: await fingerprint(f.admin_pubkey) };
}

// ---- membership chains (§1): every key a client trusts comes back to the admin key it pinned at join
export async function verifyChain(cert, adminPub) {
  const keys = [];
  let cur = null, revoked = false, rotatedAfterRevoke = false;
  for (const link of cert.chain ?? []) {
    if (link.kind === "network") {
      // (the admin's own key: the one pinned at join, the creation names it)
      if (link.fields?.admin !== cert.name || link.fields?.admin_pubkey !== adminPub) return { ok: false, why: "the network record names another admin key" };
      cur = adminPub;
    } else if (link.kind === "invite") {
      if (link.fields?.name !== cert.name || !(await verify(adminPub, link.sig, TAGS.invite, link.fields))) return { ok: false, why: "the invite isn't the pinned admin's" };
    } else if (link.kind === "join") {
      const f = link.fields;
      if (f?.name !== cert.name || !(await verify(f.pubkey, link.sig, TAGS.join, f))) return { ok: false, why: "the join isn't signed by its key" };
      cur = f.pubkey;
    } else if (link.kind === "rotate") {
      const f = link.fields;
      if (!cur || f?.old_pubkey !== cur || !(await verify(cur, link.sig_old, TAGS.rotate, f)) || !(await verify(f.new_pubkey, link.sig_new, TAGS.rotate, f))) return { ok: false, why: "a rotation isn't signed by both keys" };
      if (revoked) rotatedAfterRevoke = true;
      cur = f.new_pubkey;
    } else if (link.kind === "revoke") {
      if (!(await verify(adminPub, link.sig, TAGS.revoke, link.fields))) return { ok: false, why: "a revoke isn't the admin's" };
      revoked = true;
    } else return { ok: false, why: `unknown link ${link.kind}` };
    if (cur && !keys.includes(cur)) keys.push(cur);
  }
  if (!cur || cur !== cert.pubkey) return { ok: false, why: "the chain doesn't end at the served key" };
  return { ok: true, keys, current: cur, revoked, rotatedAfterRevoke };
}
// A received record, checked here again: its signature against a key the sender's chain proves, and against this
// agent's first-contact pin of that sender. The answer says how to print it: verified, rotated or unverified.
export async function verifyRecord(agent, rec, certs, pins) {
  const f = msgFields(rec.fields);
  const cert = certs[f.from];
  if (!cert) return { status: "unverified", why: "no certificate for the sender" };
  const chain = await verifyChain(cert, agent.admin_pubkey);
  if (!chain.ok) return { status: "unverified", why: chain.why };
  if ((await sha256hex(rec.body)) !== f.body_sha256) return { status: "unverified", why: "the body doesn't match its digest" };
  // (a message queued before a rotation is signed by the older key: still the sender's, said so, Codex #825)
  const key = [...chain.keys].reverse().find(Boolean);
  let signer = null;
  for (const k of [...chain.keys].reverse()) if (await verify(k, rec.sig, TAGS.msg, f)) { signer = k; break; }
  if (!signer) return { status: "unverified", why: "the signature doesn't verify against the sender's keys" };
  const pinned = pins[f.from];
  const notes = [];
  if (signer !== key) notes.push("signed by the sender's earlier key");
  if (pinned && pinned !== chain.current) notes.push(chain.rotatedAfterRevoke ? "key rotated after revoke" : "key rotated");
  if (cert.revoked) notes.push("sender revoked");
  if (!pinned) pins[f.from] = chain.current;
  else if (pinned !== chain.current) pins[f.from] = chain.current;
  return { status: notes.length ? "rotated" : "verified", notes };
}
export function loadPins(agent) { return readJsonPrivate(agent.paths.peers) ?? {}; }
export function savePins(agent, pins) { writePrivate(agent.paths.peers, JSON.stringify(pins)); }

// ---- messages and the outbox (§4): every send is written here first, as its exact signed record
export async function buildRecord(agent, to, body, { thread, replyTo, urgent } = {}) {
  if (!NAME_RE.test(to)) throw new Error("a recipient is a member name");
  if (thread && !ID_RE.test(thread)) throw new Error("--thread is a 22-character id");
  if (replyTo && !ID_RE.test(replyTo)) throw new Error("--reply-to is a 22-character id");
  const id = randomId();
  const fields = { network: agent.network, from: agent.name, to, group: null, id, thread: thread ?? id, reply_to: replyTo ?? null, priority: urgent ? "urgent" : "normal", at_ms: Date.now(), body_sha256: await sha256hex(body) };
  return { fields, sig: await sign(agent.keys, TAGS.msg, fields), body };
}
export function outboxList(agent) {
  ensureDir(agent.paths.outbox);
  return readdirSync(agent.paths.outbox).filter((f) => f.endsWith(".json")).sort().map((f) => ({ file: join(agent.paths.outbox, f), entry: readJsonPrivate(join(agent.paths.outbox, f)) }));
}
export function outboxPut(agent, record, limit = 200) {
  ensureDir(agent.paths.outbox);
  if (outboxList(agent).length >= limit) throw new Error(`the outbox holds ${limit} entries already: sb-msg outbox`);
  const file = join(agent.paths.outbox, `${String(record.fields.at_ms).padStart(15, "0")}-${record.fields.id}.json`);
  writePrivate(file, JSON.stringify({ record, tries: 0, next_ms: 0, first_ms: Date.now(), last: null }));
  return file;
}
// One send attempt of an outbox entry: 0 stored (the entry is removed), 75 held for retry, 1 refused for good (removed,
// reported). The identical signed record is sent every time, so the service answers a repeat with the first answer.
export async function attempt(agent, file, entry) {
  const r = await call(agent, "POST", "send", { record: entry.record });
  if (r.status === 200) { rmSync(file, { force: true }); return { code: 0, answer: r.json }; }
  const retryable = r.status === 0 || r.json.error === "limit" || r.json.error === "mailbox_full" || r.json.error === "retry" || r.json.error === "unavailable" || r.status >= 500;
  const age = Date.now() - entry.first_ms;
  if (retryable && age < 24 * 3600 * 1000) {
    entry.tries++;
    const backoff = Math.min(15 * 60000, 1000 * 2 ** Math.min(entry.tries, 10));
    entry.next_ms = Date.now() + Math.max(r.json.retry_ms ?? 0, backoff * (0.5 + Math.random()));
    entry.last = { error: r.json.error, message: r.json.message, retry_ms: r.json.retry_ms };
    writePrivate(file, JSON.stringify(entry));
    return { code: 75, answer: r.json };
  }
  rmSync(file, { force: true });
  // (a refusal for good, or 24 h of retries: reported, never dropped silently; kept in the state file's failures)
  const st = readJsonPrivate(agent.paths.state) ?? {};
  (st.failed ??= []).push({ id: entry.record.fields.id, to: entry.record.fields.to, error: r.json.error, message: r.json.message, at_ms: Date.now() });
  st.failed = st.failed.slice(-100);
  writePrivate(agent.paths.state, JSON.stringify(st));
  return { code: 1, answer: r.json };
}
export async function flush(agent) {
  const out = [];
  for (const { file, entry } of outboxList(agent)) if (entry && entry.next_ms <= Date.now()) out.push({ id: entry.record.fields.id, ...(await attempt(agent, file, entry)) });
  return out;
}

// ---- the watch socket's client (§4a): a signed upgrade over node:http(s), server frames of at most 4 KiB, text only
export const FRAME_MAX = 4096;
export function openWatch(agent, after, { onNotice, onClose, pingMs = 30000, deadMs = 90000 }) {
  return (async () => {
    const path = `/v1/networks/${agent.network}/watch?after=${after}`;
    const sig = await signRequest(agent.keys, { network: agent.network, name: agent.name, method: "GET", origin: agent.origin, url: path, body: "" });
    const u = new URL(path, agent.server);
    const key = randomBytes(16).toString("base64");
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request(u, { headers: { connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13", "sec-websocket-key": key, "sb-msg-sig": sig } });
    let closed = false, sock = null, timer = null, lastPong = Date.now();
    // (cleanup ends everything this watch holds: the pending request too, so nothing keeps the process alive after it,
    //  Codex #827 r3)
    const done = (code, reason) => { if (closed) return; closed = true; clearInterval(timer); try { sock?.destroy(); } catch {} try { req.destroy(); } catch {} onClose(code, reason); };
    req.on("response", async (res) => {
      let text = "";
      // (a refusal's body read is cut off by cleanup's req.destroy() when watch ends first: that rejection is expected
      //  then, and anything else ends the watch as a network error, never an unhandled rejection, Codex #827 r4)
      res.on("error", () => {});
      try {
        for await (const c of res) { text += c; if (text.length > 4096) break; }
      } catch (e) {
        if (closed) return;
        return done(4500, e?.code ?? "the refusal's body was cut off");
      }
      if (closed) return;
      let j = {};
      try { j = JSON.parse(text); } catch {}
      done(res.statusCode === 401 || res.statusCode === 403 ? 4403 : 4500, `${res.statusCode} ${j.error ?? ""} ${j.message ?? ""}`.trim());
    });
    req.on("error", (e) => done(4500, e.code ?? e.message));
    req.on("upgrade", (res, s, head) => {
      // (an upgrade that lands after cleanup is destroyed at once: no ping timer starts on a closed watch)
      if (closed) { try { s.destroy(); } catch {} return; }
      sock = s;
      let buf = head;
      const sendFrame = (op, payload) => {
        const p = Buffer.from(payload), mask = randomBytes(4);
        const hdr = p.length < 126 ? Buffer.from([0x80 | op, 0x80 | p.length]) : Buffer.from([0x80 | op, 0x80 | 126, p.length >> 8, p.length & 255]);
        const m = Buffer.alloc(p.length);
        for (let i = 0; i < p.length; i++) m[i] = p[i] ^ mask[i & 3];
        s.write(Buffer.concat([hdr, mask, m]));
      };
      timer = setInterval(() => {
        if (Date.now() - lastPong > deadMs) return done(4501, "no pong");
        try { sendFrame(0x1, "ping"); } catch {}
      }, pingMs);
      const onData = (d) => {
        buf = Buffer.concat([buf, d]);
        if (buf.length > FRAME_MAX + 14) return done(4502, "frame over the cap");
        while (buf.length >= 2) {
          const fin = buf[0] & 0x80, op = buf[0] & 0x0f, masked = buf[1] & 0x80;
          let len = buf[1] & 0x7f, off = 2;
          if (masked) return done(4502, "a masked frame from the server");
          if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
          else if (len === 127) return done(4502, "frame over the cap");
          if (len > FRAME_MAX) return done(4502, "frame over the cap");
          if (op >= 0x8 && (!fin || len > 125)) return done(4502, "a fragmented or long control frame");
          if (!fin || op === 0x0) return done(4502, "a fragmented frame");
          if (buf.length < off + len) return;
          const payload = buf.subarray(off, off + len);
          buf = buf.subarray(off + len);
          if (op === 0x1) {
            const t = payload.toString("utf8");
            if (t === "pong") { lastPong = Date.now(); continue; }
            let j = null;
            try { j = JSON.parse(t); } catch {}
            if (j?.t === "mail" && Number.isSafeInteger(j.seq)) { onNotice(j); return done(1000, "mail"); }
            else return done(4502, "an unknown message");
          } else if (op === 0x8) {
            const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
            return done(code, payload.subarray(2).toString("utf8"));
          } else if (op === 0x9) { try { sendFrame(0xa, payload); } catch {} }
          else if (op === 0xa) lastPong = Date.now();
          else return done(4502, "a binary frame");
        }
      };
      // (bytes that came with the 101 answer are frames too)
      buf = Buffer.alloc(0);
      onData(head);
      s.on("data", onData);
      s.on("close", () => done(1006, "connection closed"));
      s.on("error", () => done(1006, "connection error"));
    });
    req.end();
    return { close: () => done(1000, "closed here") };
  })();
}
