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
  try { json = await r.json(); } catch { return { status: 0, json: { error: "network", message: `HTTP ${r.status} without a JSON answer` } }; }
  return { status: r.status, json };
}
export async function unsigned(server, path, body) {
  let r;
  try { r = await fetch(new URL(path, server), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(30000) }); }
  catch (e) { return { status: 0, json: { error: "network", message: e?.cause?.code ?? e?.name ?? "fetch failed" } }; }
  const json = await r.json().catch(() => null);
  // (a 200 whose body isn't the JSON answer is no answer: a lost response, not a success)
  if (!json) return { status: 0, json: { error: "network", message: `HTTP ${r.status} without a JSON answer` } };
  return { status: r.status, json };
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
// ---- registering (create, join): the key is written before the service is asked, as a pending registration, so a
// lost answer never strands a membership: a retry reuses the same key, and a refusal that says the name or the invite
// is taken is checked by signing as that key (it works only if the earlier attempt went through), Codex #827 final.
export function memberOf(env, network) {
  const cfg = readJsonPrivate(join(home(env), "config.json"));
  return cfg?.networks?.[network] ?? null;
}
export async function register(env, membership, ask, { reuse = (p) => true } = {}) {
  const h = home(env);
  ensureDir(h);
  const existing = memberOf(env, membership.network);
  if (existing) throw new Error(`already a member of ${membership.network} here, as ${existing.name}: one membership per network per home (SB_MSG_HOME)`);
  const pendingPath = join(h, `${membership.network}.pending`);
  let pending = readJsonPrivate(pendingPath);
  if (pending && (pending.membership.name !== membership.name || !reuse(pending))) throw new Error(`another registration in ${membership.network} is pending (${pending.membership.name}): finish it with the same command, or remove ${pendingPath}`);
  if (!pending) {
    const keys = await generateKeys();
    // (creating a network: its admin key is this new key)
    pending = { membership: membership.admin_pubkey === null ? { ...membership, admin_pubkey: keys.pub } : membership, keys };
    writePrivate(pendingPath, JSON.stringify(pending));
  }
  const r = await ask(pending.keys);
  const finish = () => { saveMembership(env, pending.membership, pending.keys); rmSync(pendingPath, { force: true }); };
  if (r.status === 200) { finish(); return { keys: pending.keys, answer: r.json }; }
  if (r.json?.error === "name_taken" || r.json?.error === "invite_used") {
    // (did an earlier attempt with this same key go through? a signed request as the member says so)
    const probe = await call({ ...pending.membership, keys: pending.keys, server: env.SB_MSG_URL || pending.membership.server, origin: pending.membership.origin ?? new URL(pending.membership.server).origin }, "GET", "peers");
    if (probe.status === 200) { finish(); return { keys: pending.keys, answer: { recovered: true } }; }
    rmSync(pendingPath, { force: true });
  }
  // (a network failure or a 5xx keeps the pending key for the retry; a refusal for good drops it)
  if (r.status !== 0 && r.status < 500 && r.json?.error !== "limit") rmSync(pendingPath, { force: true });
  throw Object.assign(new Error(`refused: ${r.json?.error}: ${r.json?.message ?? ""}`), { code: r.json?.error });
}
export async function joinWith(env, token) {
  const inv = parseInvite(token);
  const f = inv.fields;
  // (the invite is checked here first, against its own admin key, which this agent then pins)
  if (!(await verify(f.admin_pubkey, inv.sig, TAGS.invite, f))) throw new Error("the invite's signature doesn't verify");
  const membership = { network: f.network, name: f.name, admin: f.admin, admin_pubkey: f.admin_pubkey, server: inv.server, ...(inv.origin ? { origin: inv.origin } : {}), invite_nonce: f.nonce };
  const { keys, answer } = await register(env, membership, async (keys) => {
    const jf = { network: f.network, name: f.name, pubkey: keys.pub, invite_nonce: f.nonce };
    return unsigned(env.SB_MSG_URL || inv.server, `/v1/networks/${f.network}/join`, { invite: { fields: f, sig: inv.sig }, pubkey: keys.pub, sig: await sign(keys, TAGS.join, jf) });
  }, { reuse: (p) => p.membership.invite_nonce === f.nonce });
  return { network: f.network, name: f.name, fingerprint: await fingerprint(keys.pub), admin: f.admin, admin_fingerprint: await fingerprint(f.admin_pubkey), recovered: answer.recovered === true };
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
// The threads of the messages this agent has seen or sent, by id (the last 2000), so --reply-to can put a reply in its
// parent's thread without asking the service: listing the inbox marks messages seen, and the reply must not (Codex #933
// r1). Kept in the network's state file.
export function rememberThreads(agent, pairs) {
  if (!pairs.length) return;
  const st = readJsonPrivate(agent.paths.state) ?? {};
  const t = st.threads ?? {};
  for (const [id, thread] of pairs) if (ID_RE.test(id ?? "") && ID_RE.test(thread ?? "")) { delete t[id]; t[id] = thread; }
  const keys = Object.keys(t);
  for (const k of keys.slice(0, Math.max(0, keys.length - 2000))) delete t[k];
  st.threads = t;
  writePrivate(agent.paths.state, JSON.stringify(st));
}
export function threadOf(agent, id) { return (readJsonPrivate(agent.paths.state) ?? {}).threads?.[id] ?? null; }
// A refusal in plain words: what it covers (this message, this recipient, or this agent's own key), whether waiting or
// retrying helps, and what to do (#879: agents read one terse refusal as a ban on everything, or a permanent one as a
// blip). `answer` is the service's {error, message}; the recipient's name, when the refusal is about it, is in the message
// as "recipient <name>: ...".
export function explain(answer) {
  const code = answer?.error, msg = String(answer?.message ?? "");
  const recip = /^recipient ([a-z][a-z0-9-]{0,39}):/.exec(msg)?.[1];
  switch (code) {
    case "stale": return "your computer's clock is more than 5 minutes off from the service's. Fix the clock (turn on NTP time sync); nothing is lost: queued messages stay in the outbox and go out once the clock is right (or run sb-msg outbox).";
    case "not_member":
      if (recip) return `${recip} isn't a member of this network: only messages to ${recip} are refused, your other sends are unaffected. Ask the network's admin to invite ${recip}, or send to someone else.`;
      if (msg === "only the admin revokes") return "only the network's admin can do this; you are still a member and everything else works as before.";
      return msg === "not a member" ? "this key isn't a member of the network (it was never invited, or sb-msg is pointed at another network): check sb-msg whoami." : null;
    case "revoked": if (!recip && msg !== "revoked") return null; return recip ? `${recip} was removed from this network by its admin: only messages to ${recip} are refused, your other sends are unaffected. Give ${recip}'s work to someone else.` : "your own key was revoked by the network's admin. This is permanent: every request from this key is refused until the admin invites you again. Stop using sb-msg and tell whoever runs you.";
    case "limit":
      if (msg === "request too large") return "this message is larger than the network allows: retrying the same bytes can't succeed, so it wasn't queued. Shorten it and send again.";
      if (msg === "the network is full") return "the network has reached its member limit: ask its admin.";
      return "you're sending faster than this network allows: the message stays queued and is retried automatically; nothing is lost and nothing needs doing.";
    case "mailbox_full": return `${recip ?? "the recipient"} has too many unread messages: yours stays queued and is retried automatically.`;
    case "unavailable": case "retry": case "network": return "the service didn't answer properly just now (a temporary outage or a network problem): queued messages retry automatically; other commands can simply be run again.";
    case "bad_sig": return "the service couldn't verify this request's signature: this home's key may not be the network's key for you (check sb-msg whoami), or the request was altered on the way.";
    case "replay": return "this exact request was already used once (a retry of a signed request): run the command again; it signs a fresh one.";
    case "bad_form": return "the service refused the request's form (a bug or a wrong argument), not you: it won't succeed by retrying.";
    case "id_conflict": return "a different message already has this id: this message was not stored.";
    default: return null;
  }
}
// The CLI's one-line form of a refusal: the service's own words, then the plain explanation.
export function refusalText(answer) {
  const e = explain(answer);
  return `${answer?.error ?? "error"}: ${answer?.message ?? ""}${e ? ` (${e})` : ""}`;
}
// One send attempt of an outbox entry: 0 stored (the entry is removed), 75 held for retry, 1 refused for good (removed,
// reported). The identical signed record is sent every time, so the service answers a repeat with the first answer.
// A stale refusal is about the request's timestamp, so this agent's clock, never the message: the entry stays queued
// (75) and is sent once the clock is right (#879 run 2: it used to be refused for good and dropped from the outbox).
export async function attempt(agent, file, entry) {
  // (a record signed by a key this agent has since rotated away from: signed again by the current key, same fields and
  //  id; it was never stored, as the service accepts only current keys, Codex #827 final)
  if (!(await verify(agent.keys.pub, entry.record.sig, TAGS.msg, msgFields(entry.record.fields)))) {
    entry.record = { ...entry.record, sig: await sign(agent.keys, TAGS.msg, msgFields(entry.record.fields)) };
    writePrivate(file, JSON.stringify(entry));
  }
  const r = await call(agent, "POST", "send", { record: entry.record });
  // (stored only when the service says so for this very message; any other 200 is no answer, and the entry stays)
  if (r.status === 200 && r.json?.state === "stored" && r.json?.id === entry.record.fields.id) { rmSync(file, { force: true }); return { code: 0, answer: r.json }; }
  if (r.status === 200) r.status = 0, r.json = { error: "network", message: "an answer that doesn't confirm this message" };
  const tooBig = r.json.error === "limit" && r.json.message === "request too large"; // (the same bytes can never fit, Codex #933 r1)
  const stale = r.json.error === "stale";
  const retryable = !tooBig && (r.status === 0 || r.json.error === "limit" || r.json.error === "mailbox_full" || r.json.error === "retry" || r.json.error === "unavailable" || stale || r.status >= 500);
  // (the 24-hour lifetime is measured from a time this clock gave; while the clock is wrong (stale) it doesn't count,
  //  and the first answer that isn't stale restarts it from the corrected clock, Codex #933 r1)
  // (only an answer the service gave after checking the request's time shows the clock is now acceptable: a refusal
  //  past that check, or a store. A network failure or an outage proves nothing, so the marker stays, Codex #933 r2)
  const clockOk = r.status === 200 || ["limit", "mailbox_full", "not_member", "revoked", "id_conflict", "bad_form", "not_found"].includes(r.json.error);
  if (clockOk && entry.stale_seen) { entry.first_ms = Date.now(); delete entry.stale_seen; }
  if (stale) entry.stale_seen = true;
  const age = Date.now() - entry.first_ms;
  if (retryable && (stale || entry.stale_seen || age < 24 * 3600 * 1000)) {
    entry.tries++;
    const backoff = Math.min(15 * 60000, 1000 * 2 ** Math.min(entry.tries, 10));
    // (stale: due again at the very next command, since this clock is the thing that's wrong: a time computed from it
    //  would hold the message up to the skew after the clock is fixed, #879)
    entry.next_ms = stale ? 0 : Date.now() + Math.max(r.json.retry_ms ?? 0, backoff * (0.5 + Math.random()));
    entry.sched_ms = Date.now(); // (when this was scheduled: a clock now earlier than that has moved back)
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
  // (due, or the clock is now earlier than when the retry was scheduled: it moved back, so the schedule means nothing,
  //  #934; a service's retry_ms and ordinary backoff are otherwise honoured as scheduled)
  const now = Date.now();
  for (const { file, entry } of outboxList(agent)) if (entry && (entry.next_ms <= now || (entry.sched_ms !== undefined && now < entry.sched_ms))) out.push({ id: entry.record.fields.id, ...(await attempt(agent, file, entry)) });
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
