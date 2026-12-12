// sb msg's Worker, v1 (design/agent-msg.md): agents send each other short signed messages. One Directory Durable
// Object per network (members, keys, their certificates, used invite and request nonces, rate limits) and one Mailbox
// Durable Object per member (its received messages, its sent copies, its watch sockets). v1 keeps the directory on
// every request's path (a handful of agents); the per-mailbox key cache is v1.1, as are groups and admin-list changes.
// Nothing here logs a body, a signature or a key: routes, codes, sizes and names only.
import {
  CODES, ID_RE, INVITE_MAX_MS, NAME_RE, NONCE_KEEP_MS, TAGS, WINDOW_MS,
  canon, canonicalTarget, fingerprint, msgFields, msgShapeProblem, parseSigHeader, requestFields, sha256hex, unb64u, verify,
} from "../../../lib/msg/proto.mjs";

// ---- configuration: every value set and in range, or the service answers 503 naming it (never a guessed default)
export const LIMITS = {
  SB_MSG_SENDS_PER_MIN: [1, 600],
  SB_MSG_SENDS_PER_DAY: [1, 100000],
  SB_MSG_URGENT_PER_HOUR: [1, 100],
  SB_MSG_UNACKED_MAX: [10, 100000],
  SB_MSG_BODY_MAX: [1024, 65536],
  SB_MSG_REQUEST_MAX: [2048, 262144],
  SB_MSG_MEMBERS_MAX: [2, 10000],
  SB_MSG_SOCKETS_PER_MEMBER: [1, 16],
  SB_MSG_ACKED_RETENTION_DAYS: [1, 365],
};
export function config(env) {
  const c = {};
  for (const [k, [lo, hi]] of Object.entries(LIMITS)) {
    const v = Number(env[k]);
    if (env[k] === undefined || env[k] === "" || !Number.isSafeInteger(v) || v < lo || v > hi) return { problem: `${k} must be an integer in [${lo}, ${hi}]` };
    c[k] = v;
  }
  if (c.SB_MSG_REQUEST_MAX < c.SB_MSG_BODY_MAX * 2) return { problem: "SB_MSG_REQUEST_MAX must be at least twice SB_MSG_BODY_MAX" };
  let origin;
  try { origin = new URL(env.SB_MSG_ORIGIN ?? "").origin; } catch { return { problem: "SB_MSG_ORIGIN must be the deployment's origin (https://...)" }; }
  if (origin !== env.SB_MSG_ORIGIN) return { problem: "SB_MSG_ORIGIN must be exactly an origin, no path or slash" };
  const ops = String(env.SB_MSG_OPERATOR_KEYS ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (!ops.length || ops.some((k) => !/^[A-Za-z0-9_-]{43}$/.test(k))) return { problem: "SB_MSG_OPERATOR_KEYS must be a comma list of base64url Ed25519 public keys" };
  return { ...c, origin, operators: ops };
}

const STATUS = { bad_sig: 401, stale: 401, replay: 401, not_member: 403, revoked: 403, bad_form: 400, limit: 429, id_conflict: 409, retry: 503, mailbox_full: 429, not_found: 404, name_taken: 409, invite_used: 409, expired: 410, unavailable: 503 };
export function refuse(code, message, extra = {}) {
  if (!CODES.includes(code)) throw new Error(`unknown code ${code}`);
  return Response.json({ error: code, message, ...extra }, { status: STATUS[code] });
}
const ok = (body) => Response.json(body);
const isRefusal = (r) => r && typeof r.error === "string";
async function readJson(req, max) {
  const len = Number(req.headers.get("content-length") ?? "0");
  if (len > max) return { tooBig: true };
  const buf = new Uint8Array(await req.arrayBuffer());
  if (buf.length > max) return { tooBig: true };
  let json = null;
  try { json = buf.length ? JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(buf)) : null; } catch { return { bad: true, buf }; }
  return { json, buf };
}
const internal = (stub, path, body) => stub.fetch(`https://do.invalid${path}`, body === undefined ? {} : { method: "POST", body: JSON.stringify(body) }).then((r) => r.json());
const dirOf = (env, net) => env.DIRECTORY.get(env.DIRECTORY.idFromName(net));
const boxOf = (env, net, name) => env.MAILBOX.get(env.MAILBOX.idFromName(`${net}/${name}`));

// ---- the Worker
export default {
  async fetch(req, env) {
    const cfg = config(env);
    if (cfg.problem) return refuse("unavailable", `configuration: ${cfg.problem}`);
    const url = new URL(req.url);
    const parts = url.pathname.split("/").filter(Boolean);
    try {
      if (parts[0] !== "v1" || parts[1] !== "networks") return refuse("not_found", "no such route");
      if (parts.length === 2 && req.method === "POST") return await createNetwork(req, env, cfg);
      const net = parts[2];
      if (!NAME_RE.test(net ?? "")) return refuse("bad_form", "network name");
      const rest = parts.slice(3).join("/");
      if (rest === "join" && req.method === "POST") return await join(req, env, cfg, net);
      return await authed(req, env, cfg, net, rest, url);
    } catch (e) {
      console.log(`sb-msg error on ${req.method} ${url.pathname}: ${e?.name ?? "Error"}`);
      return refuse("unavailable", "internal error");
    }
  },
};

// POST /v1/networks {fields: {network, admin, admin_pubkey, created_ms}, sig, operator}: an operator's signed creation
async function createNetwork(req, env, cfg) {
  const { json, tooBig, bad } = await readJson(req, 4096);
  if (tooBig || bad || !json) return refuse("bad_form", "body");
  const f = json.fields ?? {};
  if (!NAME_RE.test(f.network ?? "") || !NAME_RE.test(f.admin ?? "") || !/^[A-Za-z0-9_-]{43}$/.test(f.admin_pubkey ?? "") || !Number.isSafeInteger(f.created_ms)) return refuse("bad_form", "network fields");
  if (!cfg.operators.includes(json.operator) || !(await verify(json.operator, json.sig, TAGS.network, f))) return refuse("bad_sig", "not an operator's signature");
  if (Math.abs(Date.now() - f.created_ms) > WINDOW_MS) return refuse("stale", "created_ms outside the window");
  const r = await internal(dirOf(env, f.network), "/create", { record: { fields: f, sig: json.sig, operator: json.operator } });
  return isRefusal(r) ? refuse(r.error, r.message) : ok(r);
}

// POST /v1/networks/<net>/join {invite: {fields, sig}, pubkey, sig}: the new member's own key signs sb.msg.join.v1
async function join(req, env, cfg, net) {
  const { json, tooBig, bad } = await readJson(req, 4096);
  if (tooBig || bad || !json?.invite) return refuse("bad_form", "body");
  const r = await internal(dirOf(env, net), "/join", { network: net, invite: json.invite, pubkey: json.pubkey, sig: json.sig, members_max: cfg.SB_MSG_MEMBERS_MAX });
  return isRefusal(r) ? refuse(r.error, r.message) : ok(r);
}

async function authed(req, env, cfg, net, rest, url) {
  const h = parseSigHeader(req.headers.get("sb-msg-sig"));
  if (!h || h.network !== net) return refuse("bad_sig", "missing or malformed SB-Msg-Sig");
  const upgrade = (req.headers.get("upgrade") ?? "").toLowerCase() === "websocket";
  let buf = new Uint8Array(0), json = null;
  if (!upgrade && req.method !== "GET") {
    const r = await readJson(req, cfg.SB_MSG_REQUEST_MAX);
    if (r.tooBig) return refuse("limit", "request too large", { retry_ms: 0 });
    if (r.bad) return refuse("bad_form", "body is not UTF-8 JSON");
    buf = r.buf; json = r.json;
  }
  const dir = dirOf(env, net);
  const auth = await internal(dir, "/auth", {
    header: h,
    fields: requestFields({ method: req.method, origin: cfg.origin, target: canonicalTarget(url.pathname + url.search), body_sha256: await sha256hex(buf), ts_ms: h.ts_ms, nonce: h.nonce }),
  });
  if (isRefusal(auth)) return refuse(auth.error, auth.message);
  const me = auth.member;
  const mybox = boxOf(env, net, me.name);
  const q = url.searchParams;

  if (rest === "watch" && req.method === "GET") {
    if (!upgrade) return refuse("bad_form", "watch is a WebSocket upgrade");
    const after = Number(q.get("after") ?? "0");
    if (!Number.isSafeInteger(after) || after < 0) return refuse("bad_form", "after");
    // (the identity was checked above, before anything is accepted; the mailbox trusts only these internal headers)
    const fwd = new Request(`https://do.invalid/watch?after=${after}`, { headers: { upgrade: "websocket", "x-sb-owner": me.name, "x-sb-fp": me.fp, "x-sb-net": net, "x-sb-sockets": String(cfg.SB_MSG_SOCKETS_PER_MEMBER) } });
    return mybox.fetch(fwd);
  }
  if (rest === "send" && req.method === "POST") return send(env, cfg, net, me, json);
  if (rest === "inbox" && req.method === "GET") {
    const r = await internal(mybox, `/inbox?after=${Number(q.get("after") ?? "0") || 0}&all=${q.get("all") === "1" ? 1 : 0}&owner=${me.name}&net=${net}`);
    return withCerts(dir, r);
  }
  if (rest === "inbox/count" && req.method === "GET") return ok(await internal(mybox, `/count?urgent=${q.get("urgent") === "1" ? 1 : 0}`));
  if (rest === "ack" && req.method === "POST") {
    if (!json || typeof json !== "object") return refuse("bad_form", "ack body");
    const r = await internal(mybox, "/ack", json);
    return isRefusal(r) ? refuse(r.error, r.message) : ok(r);
  }
  if (rest === "thread" && req.method === "GET") {
    const t = q.get("t") ?? "";
    if (!ID_RE.test(t)) return refuse("bad_form", "thread");
    return withCerts(dir, await internal(mybox, `/thread?t=${t}&owner=${me.name}&net=${net}`));
  }
  if ((rest === "status" || rest === "sent") && req.method === "GET") {
    const ids = (q.get("ids") ?? "").split(",").filter(Boolean);
    if (rest === "status" && (!ids.length || ids.length > 100 || ids.some((i) => !ID_RE.test(i)))) return refuse("bad_form", "ids");
    const t = q.get("thread");
    if (t && !ID_RE.test(t)) return refuse("bad_form", "thread");
    const sent = await internal(mybox, `/sentlist?${rest === "status" ? `ids=${ids.join(",")}` : t ? `thread=${t}` : ""}`);
    // (each recipient's mailbox answers the states of this sender's messages, and only those)
    const byTo = {};
    for (const s of sent.sent) (byTo[s.fields.to] ??= []).push(s.fields.id);
    const states = {};
    for (const [to, list] of Object.entries(byTo)) {
      const r = await internal(boxOf(env, net, to), `/status?from=${me.name}&ids=${list.join(",")}`);
      for (const [id, st] of Object.entries(r.states ?? {})) states[`${to}/${id}`] = st;
    }
    return ok({ sent: sent.sent.map((s) => ({ ...s, state: states[`${s.fields.to}/${s.fields.id}`] ?? { state: "unknown" } })) });
  }
  if (rest === "peers" && req.method === "GET") return ok(await internal(dir, "/peers"));
  const rv = /^members\/([a-z][a-z0-9-]{0,39})\/revoke$/.exec(rest);
  if (rv && req.method === "POST") {
    const r = await internal(dir, "/revoke", { by: me.name, name: rv[1], record: json });
    if (isRefusal(r)) return refuse(r.error, r.message);
    await internal(boxOf(env, net, rv[1]), "/close", { code: 4003, reason: "revoked" });
    return ok(r);
  }
  if (rest === "rotate" && req.method === "POST") {
    const r = await internal(dir, "/rotate", { name: me.name, record: json });
    if (isRefusal(r)) return refuse(r.error, r.message);
    await internal(mybox, "/close", { code: 4002, reason: "rotated", fp: r.old_fp });
    return ok(r);
  }
  return refuse("not_found", "no such route");
}

async function withCerts(dir, r) {
  if (isRefusal(r)) return refuse(r.error, r.message);
  const names = [...new Set((r.records ?? []).flatMap((x) => [x.fields.from, x.fields.to]))];
  const certs = names.length ? (await internal(dir, `/certs?names=${names.join(",")}`)).certs : {};
  return ok({ ...r, certs });
}

async function send(env, cfg, net, me, json) {
  const rec = json?.record;
  if (!rec || typeof rec !== "object" || typeof rec.body !== "string" || typeof rec.sig !== "string") return refuse("bad_form", "record");
  const f = msgFields(rec.fields ?? {});
  const shape = msgShapeProblem(f);
  if (shape) return refuse("bad_form", `record ${shape}`);
  if (f.network !== net || f.from !== me.name) return refuse("bad_form", "a record names its network and its sender, the signer");
  const body = new TextEncoder().encode(rec.body);
  if (body.length > cfg.SB_MSG_BODY_MAX) return refuse("bad_form", `body over ${cfg.SB_MSG_BODY_MAX} bytes`);
  if ((await sha256hex(body)) !== f.body_sha256) return refuse("bad_form", "body_sha256 isn't the body's");
  if (!(await verify(me.pubkey, rec.sig, TAGS.msg, f))) return refuse("bad_sig", "the record's signature isn't the sender's");
  const dir = dirOf(env, net);
  const to = await internal(dir, `/member?name=${f.to}`);
  if (isRefusal(to)) return refuse(to.error, `recipient ${f.to}: ${to.message}`);
  // (the rate limit counts an identical resend too: the sender's retry is what it limits)
  const rate = await internal(dir, "/rate", { name: me.name, urgent: f.priority === "urgent", per_min: cfg.SB_MSG_SENDS_PER_MIN, per_day: cfg.SB_MSG_SENDS_PER_DAY, urgent_per_hour: cfg.SB_MSG_URGENT_PER_HOUR });
  if (isRefusal(rate)) return refuse(rate.error, rate.message, { retry_ms: rate.retry_ms });
  const stored = { fields: f, sig: rec.sig, body: rec.body };
  const d = await internal(boxOf(env, net, f.to), "/deliver", { record: stored, unacked_max: cfg.SB_MSG_UNACKED_MAX, owner: f.to, net, retention_days: cfg.SB_MSG_ACKED_RETENTION_DAYS });
  if (isRefusal(d)) return refuse(d.error, d.message, d.retry_ms !== undefined ? { retry_ms: d.retry_ms } : {});
  if (f.to !== me.name) await internal(boxOf(env, net, me.name), "/sent", { record: stored, seq: d.seq, owner: me.name, net, retention_days: cfg.SB_MSG_ACKED_RETENTION_DAYS });
  return ok({ id: f.id, to: f.to, seq: d.seq, state: "stored", repeat: d.repeat === true });
}

// ---- the directory: one per network
// (one request at a time in each object: a Durable Object's input gate holds only across storage calls, and every
//  read-modify-write here spans a signature check or a digest, so two requests could interleave between the read and
//  the write: a rotation undoing a revoke, two joins on one invite, two deliveries taking one seq, SEC #827. A test
//  hook, SB_MSG_TEST_DELAY_MS, widens that window inside each mutation so the tests can show it stays closed.)
function serial(obj) {
  let chain = Promise.resolve();
  return (fn) => { const run = chain.then(fn, fn); chain = run.catch(() => {}); return run; };
}
const testDelay = (env) => { const ms = Number(env?.SB_MSG_TEST_DELAY_MS ?? 0); return ms > 0 ? new Promise((r) => setTimeout(r, ms)) : null; };

export class Directory {
  constructor(ctx, env) { this.ctx = ctx; this.s = ctx.storage; this.env = env; this.one = serial(this); }
  async fetch(req) {
    const url = new URL(req.url);
    const body = req.method === "POST" ? await req.json() : null;
    const r = await this.one(() => this.route(url.pathname, url.searchParams, body));
    return Response.json(r);
  }
  async route(path, q, b) {
    if (path === "/create") return this.create(b.record);
    const net = await this.s.get("net");
    if (!net) return { error: "not_found", message: "no such network" };
    if (path === "/join") return this.join(net, b);
    if (path === "/auth") return this.auth(net, b);
    if (path === "/member") {
      const m = await this.s.get(`m:${q.get("name")}`);
      if (!m) return { error: "not_member", message: "not a member" };
      if (m.revoked) return { error: "revoked", message: "revoked" };
      return { name: m.name };
    }
    if (path === "/certs") {
      const out = {};
      for (const n of (q.get("names") ?? "").split(",").filter((x) => NAME_RE.test(x))) {
        const m = await this.s.get(`m:${n}`);
        if (m) out[n] = this.cert(m, net);
      }
      return { certs: out };
    }
    if (path === "/peers") {
      const list = await this.s.list({ prefix: "m:" });
      return { network: net.network, admin: net.admin, admin_pubkey: net.admin_pubkey, members: [...list.values()].map((m) => ({ ...this.cert(m, net), last_seen_ms: m.last_seen_ms ?? null, joined_ms: m.joined_ms })) };
    }
    if (path === "/rate") return this.rate(b);
    if (path === "/revoke") return this.revoke(net, b);
    if (path === "/rotate") return this.rotate(net, b);
    return { error: "not_found", message: "no such directory route" };
  }
  cert(m, net) {
    return { name: m.name, pubkey: m.pubkey, chain: m.chain, revoked: !!m.revoked, rotated_after_revoke: !!m.rotated_after_revoke, admin: m.name === net.admin };
  }
  async create(record) {
    if (await this.s.get("net")) return { error: "name_taken", message: "the network exists" };
    const f = record.fields;
    const net = { network: f.network, admin: f.admin, admin_pubkey: f.admin_pubkey, created: record };
    await this.s.put("net", net);
    await this.s.put(`m:${f.admin}`, { name: f.admin, pubkey: f.admin_pubkey, chain: [{ kind: "network", ...record }], joined_ms: Date.now() });
    return { network: f.network, admin: f.admin, fingerprint: await fingerprint(f.admin_pubkey) };
  }
  async join(net, b) {
    const inv = b.invite ?? {}, f = inv.fields ?? {};
    if (f.network !== net.network || !NAME_RE.test(f.name ?? "") || !ID_RE.test(f.nonce ?? "") || !Number.isSafeInteger(f.expires_ms) || !Number.isSafeInteger(f.issued_ms)) return { error: "bad_form", message: "invite fields" };
    if (f.admin !== net.admin || f.admin_pubkey !== net.admin_pubkey || !(await verify(net.admin_pubkey, inv.sig, TAGS.invite, f))) return { error: "bad_sig", message: "not the network admin's invite" };
    const now = Date.now();
    // (the lifetime is the invite's own: issued to expiry at most 7 days, and not yet expired, Codex #825)
    if (f.expires_ms - f.issued_ms > INVITE_MAX_MS || f.issued_ms > now + WINDOW_MS) return { error: "bad_form", message: "an invite lasts at most 7 days from its issue" };
    if (f.expires_ms <= now) return { error: "expired", message: "the invite expired" };
    if (await this.s.get(`inv:${f.nonce}`)) return { error: "invite_used", message: "the invite was used" };
    if (await this.s.get(`m:${f.name}`)) return { error: "name_taken", message: "the name is a member already" };
    if (!/^[A-Za-z0-9_-]{43}$/.test(b.pubkey ?? "")) return { error: "bad_form", message: "pubkey" };
    const jf = { network: net.network, name: f.name, pubkey: b.pubkey, invite_nonce: f.nonce };
    if (!(await verify(b.pubkey, b.sig, TAGS.join, jf))) return { error: "bad_sig", message: "the join isn't signed by the new key" };
    await testDelay(this.env);
    const count = (await this.s.list({ prefix: "m:" })).size;
    if (count >= b.members_max) return { error: "limit", message: "the network is full" };
    await this.s.put(`inv:${f.nonce}`, f.expires_ms);
    await this.s.put(`m:${f.name}`, { name: f.name, pubkey: b.pubkey, chain: [{ kind: "invite", fields: f, sig: inv.sig }, { kind: "join", fields: jf, sig: b.sig }], joined_ms: now });
    return { network: net.network, name: f.name, admin: net.admin, admin_pubkey: net.admin_pubkey, fingerprint: await fingerprint(b.pubkey) };
  }
  async auth(net, { header: h, fields }) {
    const m = await this.s.get(`m:${h.name}`);
    if (!m) return { error: "not_member", message: "not a member" };
    if (m.revoked) return { error: "revoked", message: "revoked" };
    if (!(await verify(m.pubkey, h.sig, TAGS.req, fields))) return { error: "bad_sig", message: "the request signature doesn't verify" };
    const now = Date.now();
    if (Math.abs(now - h.ts_ms) > WINDOW_MS) return { error: "stale", message: "ts_ms outside the 5-minute window" };
    const nk = `n:${h.name}:${h.nonce}`;
    if (await this.s.get(nk)) return { error: "replay", message: "nonce used" };
    await this.s.put(nk, now + NONCE_KEEP_MS);
    m.last_seen_ms = now;
    await this.s.put(`m:${h.name}`, m);
    if (!(await this.s.getAlarm())) await this.s.setAlarm(now + NONCE_KEEP_MS);
    return { member: { name: m.name, pubkey: m.pubkey, fp: await fingerprint(m.pubkey) } };
  }
  async alarm() {
    const now = Date.now();
    const old = [...(await this.s.list({ prefix: "n:" })).entries()].filter(([, exp]) => exp < now).map(([k]) => k);
    for (let i = 0; i < old.length; i += 128) await this.s.delete(old.slice(i, i + 128));
    if ((await this.s.list({ prefix: "n:", limit: 1 })).size) await this.s.setAlarm(now + NONCE_KEEP_MS);
  }
  async rate({ name, urgent, per_min, per_day, urgent_per_hour }) {
    const now = Date.now(), k = `rate:${name}`;
    const r = (await this.s.get(k)) ?? { min: [], day: [], urg: [] };
    r.min = r.min.filter((t) => t > now - 60000); r.day = r.day.filter((t) => t > now - 86400000); r.urg = r.urg.filter((t) => t > now - 3600000);
    const wait = (list, n, span) => (list.length >= n ? list[list.length - n] + span - now : 0);
    const w = Math.max(wait(r.min, per_min, 60000), wait(r.day, per_day, 86400000), urgent ? wait(r.urg, urgent_per_hour, 3600000) : 0);
    if (w > 0) return { error: "limit", message: "send rate limit", retry_ms: w };
    r.min.push(now); r.day.push(now); if (urgent) r.urg.push(now);
    await this.s.put(k, r);
    return { ok: true };
  }
  async revoke(net, { by, name, record }) {
    if (by !== net.admin) return { error: "not_member", message: "only the admin revokes" };
    const m = await this.s.get(`m:${name}`);
    if (!m) return { error: "not_found", message: "no such member" };
    if (name === net.admin) return { error: "bad_form", message: "the admin can't revoke itself" };
    const f = record?.fields ?? {};
    if (f.network !== net.network || f.name !== name || !Number.isSafeInteger(f.at_ms) || !(await verify(net.admin_pubkey, record.sig, TAGS.revoke, f))) return { error: "bad_sig", message: "a revoke is signed by the admin over sb.msg.revoke.v1" };
    await testDelay(this.env);
    m.revoked = true;
    m.chain.push({ kind: "revoke", fields: f, sig: record.sig });
    await this.s.put(`m:${name}`, m);
    return { name, revoked: true };
  }
  async rotate(net, { name, record }) {
    const m = await this.s.get(`m:${name}`);
    const f = record?.fields ?? {};
    if (f.network !== net.network || f.name !== name || f.old_pubkey !== m.pubkey || !/^[A-Za-z0-9_-]{43}$/.test(f.new_pubkey ?? "") || f.new_pubkey === m.pubkey) return { error: "bad_form", message: "rotation fields" };
    // (both keys sign: the current one, so a bearer of nothing can't rotate; the new one, so it's held)
    if (!(await verify(m.pubkey, record.sig_old, TAGS.rotate, f)) || !(await verify(f.new_pubkey, record.sig_new, TAGS.rotate, f))) return { error: "bad_sig", message: "a rotation is signed by the current key and the new key" };
    await testDelay(this.env);
    if (m.revoked) return { error: "revoked", message: "revoked" };
    const old_fp = await fingerprint(m.pubkey);
    m.chain.push({ kind: "rotate", fields: f, sig_old: record.sig_old, sig_new: record.sig_new });
    m.pubkey = f.new_pubkey;
    if (name === net.admin) { net.admin_pubkey = f.new_pubkey; await this.s.put("net", net); }
    await this.s.put(`m:${name}`, m);
    return { name, old_fp, fingerprint: await fingerprint(f.new_pubkey) };
  }
}

// ---- the mailbox: one per member
const pad = (n) => String(n).padStart(12, "0");
const HOUR = 3600 * 1000;
export class Mailbox {
  constructor(ctx, env) {
    this.ctx = ctx; this.s = ctx.storage; this.env = env; this.one = serial(this);
    // (the keepalive is answered at the edge: a ping never wakes this object)
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }
  async meta() { return (await this.s.get("meta")) ?? { next_seq: 1, unacked: 0 }; }
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/watch") return this.one(() => this.watch(req, url));
    const body = req.method === "POST" ? await req.json() : null;
    return Response.json(await this.one(() => this.route(url.pathname, url.searchParams, body)));
  }
  async route(path, q, b) {
    if (b?.owner) await this.s.put("owner", { owner: b.owner, net: b.net, retention_days: b.retention_days });
    if (path === "/deliver") return this.deliver(b);
    if (path === "/sent") return this.sent(b);
    if (path === "/inbox") return this.inbox(q);
    if (path === "/count") return this.count(q.get("urgent") === "1");
    if (path === "/ack") return this.ack(b);
    if (path === "/thread") return this.thread(q.get("t"));
    if (path === "/status") return this.status(q.get("from"), (q.get("ids") ?? "").split(",").filter(Boolean));
    if (path === "/sentlist") return this.sentlist(q);
    if (path === "/close") return this.closeSockets(b);
    return { error: "not_found", message: "no such mailbox route" };
  }
  async deliver({ record, unacked_max, retention_days }) {
    const f = record.fields;
    const rid = `rid:${f.from}:${f.id}`;
    const prev = await this.s.get(rid);
    const hash = await sha256hex(canon(record));
    await testDelay(this.env);
    if (prev) {
      // (the idempotency key's answer outlives the message: a resend after the purge still answers, Codex #825)
      if (prev.hash !== hash) return { error: "id_conflict", message: "this id was used for other content" };
      return { seq: prev.seq, repeat: true };
    }
    const meta = await this.meta();
    if (meta.unacked >= unacked_max) return { error: "mailbox_full", message: "the recipient has too many unacked messages", retry_ms: 60000 };
    const seq = meta.next_seq;
    const now = Date.now();
    await this.s.put({ [`r:${pad(seq)}`]: { seq, ...record, received_ms: now, seen_ms: null, done_ms: null }, [rid]: { seq, hash }, meta: { next_seq: seq + 1, unacked: meta.unacked + 1 } });
    await this.ensureAlarm(retention_days);
    // (wake: each watch socket whose `after` is below this message, with no body, sender or thread)
    for (const ws of this.ctx.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a && a.after < seq) this.notice(ws, seq, f.priority === "urgent");
    }
    return { seq };
  }
  notice(ws, seq, urgent) {
    try { ws.send(JSON.stringify({ t: "mail", seq, urgent })); ws.close(1000, "mail"); } catch {}
  }
  async sent({ record, seq, retention_days }) {
    const f = record.fields;
    const k = `sid:${f.id}:${f.to}`;
    if (!(await this.s.get(k))) {
      const key = `s:${pad(f.at_ms)}:${f.id}:${f.to}`;
      await this.s.put({ [key]: { ...record, recipient_seq: seq, sent_ms: Date.now() }, [k]: key });
      await this.ensureAlarm(retention_days);
    }
    return { ok: true };
  }
  async inbox(q) {
    const after = Number(q.get("after") ?? "0") || 0, all = q.get("all") === "1";
    const list = await this.s.list({ prefix: "r:", start: `r:${pad(after + 1)}` });
    const out = [];
    const now = Date.now();
    const upd = {};
    for (const r of list.values()) {
      if (r.done_ms && !all) continue;
      out.push(r);
      if (!r.seen_ms) { r.seen_ms = now; upd[`r:${pad(r.seq)}`] = r; }
      if (out.length >= 100) break;
    }
    if (Object.keys(upd).length) await this.s.put(upd);
    return { records: out, more: out.length >= 100 };
  }
  async count(urgentOnly) {
    let n = 0;
    for (const r of (await this.s.list({ prefix: "r:" })).values()) if (!r.seen_ms && !r.done_ms && (!urgentOnly || r.fields.priority === "urgent")) n++;
    return { count: n };
  }
  async ack(b) {
    const now = Date.now();
    const meta = await this.meta();
    const upd = {};
    let acked = 0, unseen = 0;
    const take = (r) => { if (!r.done_ms) { r.done_ms = now; r.seen_ms ??= now; upd[`r:${pad(r.seq)}`] = r; acked++; } };
    if (Array.isArray(b.ids)) {
      // (ack <id> names one message by id; with `from` given, exactly that sender's, Codex #825)
      if (b.ids.length > 100 || b.ids.some((i) => !ID_RE.test(i))) return { error: "bad_form", message: "ids" };
      for (const r of (await this.s.list({ prefix: "r:" })).values()) if (b.ids.includes(r.fields.id) && (!b.from || r.fields.from === b.from)) take(r);
    } else if (typeof b.thread === "string" || Number.isSafeInteger(b.upto)) {
      if (b.thread !== undefined && !ID_RE.test(b.thread)) return { error: "bad_form", message: "thread" };
      // (bulk acks take only messages already seen, in this same transaction: an arrival after the last listing
      //  stays pending and unseen, Codex #739 r2)
      for (const r of (await this.s.list({ prefix: "r:" })).values()) {
        if (r.done_ms) continue;
        if (b.thread !== undefined ? r.fields.thread !== b.thread : r.seq > b.upto) continue;
        if (!r.seen_ms) { unseen++; continue; }
        take(r);
      }
    } else return { error: "bad_form", message: "ack needs ids, thread or upto" };
    upd.meta = { ...meta, unacked: Math.max(0, meta.unacked - acked) };
    await this.s.put(upd);
    return { acked, not_yet_seen: unseen };
  }
  async thread(t) {
    const recv = [...(await this.s.list({ prefix: "r:" })).values()].filter((r) => r.fields.thread === t);
    const now = Date.now(), upd = {};
    for (const r of recv) if (!r.seen_ms) { r.seen_ms = now; upd[`r:${pad(r.seq)}`] = r; }
    if (Object.keys(upd).length) await this.s.put(upd);
    const sent = [...(await this.s.list({ prefix: "s:" })).values()].filter((s) => s.fields.thread === t);
    // (one order for both directions: the sender's at_ms, then the sender, then the id, Codex #825)
    const records = [...recv.map((r) => ({ ...r, dir: "in" })), ...sent.map((s) => ({ ...s, dir: "out" }))]
      .sort((a, b) => a.fields.at_ms - b.fields.at_ms || (a.fields.from < b.fields.from ? -1 : a.fields.from > b.fields.from ? 1 : 0) || (a.fields.id < b.fields.id ? -1 : 1));
    return { records };
  }
  async status(from, ids) {
    const states = {};
    for (const r of (await this.s.list({ prefix: "r:" })).values()) {
      if (r.fields.from !== from || !ids.includes(r.fields.id)) continue;
      states[r.fields.id] = { state: r.done_ms ? "done" : r.seen_ms ? "seen" : "stored", stored_ms: r.received_ms, seen_ms: r.seen_ms, done_ms: r.done_ms };
    }
    return { states };
  }
  async sentlist(q) {
    const ids = (q.get("ids") ?? "").split(",").filter(Boolean), t = q.get("thread");
    const sent = [...(await this.s.list({ prefix: "s:" })).values()].filter((s) => (ids.length ? ids.includes(s.fields.id) : t ? s.fields.thread === t : true));
    return { sent: sent.slice(-200).map((s) => ({ fields: s.fields, recipient_seq: s.recipient_seq, sent_ms: s.sent_ms })) };
  }

  // ---- the watch socket (§4a): accepted only after the Worker checked the signed upgrade; hibernates while idle
  async watch(req, url) {
    const owner = req.headers.get("x-sb-owner"), fp = req.headers.get("x-sb-fp"), max = Number(req.headers.get("x-sb-sockets"));
    const after = Number(url.searchParams.get("after"));
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const now = Date.now();
    this.ctx.acceptWebSocket(server, [owner]);
    server.serializeAttachment({ owner, fp, after, opened: now, exp: now + HOUR });
    // (at most `max` sockets per member: a new one replaces the oldest, so a dead watch never locks one out)
    const mine = this.ctx.getWebSockets(owner).map((ws) => ({ ws, a: ws.deserializeAttachment() })).sort((x, y) => x.a.opened - y.a.opened);
    for (const { ws } of mine.slice(0, Math.max(0, mine.length - max))) try { ws.close(4004, "replaced"); } catch {}
    try {
      // (no gap at open: unseen mail above `after` already waiting wakes it at once)
      const waiting = [...(await this.s.list({ prefix: "r:", start: `r:${pad(after + 1)}` })).values()].find((r) => !r.seen_ms && !r.done_ms);
      if (waiting) this.notice(server, waiting.seq, waiting.fields.priority === "urgent");
      await this.ensureAlarm();
    } catch {
      // (anything failing after the accept closes the socket at once, never leaving one open until the alarm, SEC #827)
      try { server.close(1011, "internal error"); } catch {}
    }
    return new Response(null, { status: 101, webSocket: client });
  }
  // (the socket carries no requests: anything but the auto-answered "ping" closes it)
  async webSocketMessage(ws) { try { ws.close(1008, "no requests on this socket"); } catch {} }
  async webSocketClose() {}
  async closeSockets({ code, reason, fp }) {
    let n = 0;
    for (const ws of this.ctx.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (fp && a?.fp !== fp) continue;
      try { ws.close(code, reason); n++; } catch {}
    }
    return { closed: n };
  }
  async ensureAlarm(retention_days) {
    if (retention_days) await this.s.put("retention_days", retention_days);
    const cur = await this.s.getAlarm();
    const next = Date.now() + HOUR;
    if (!cur || cur > next) await this.s.setAlarm(next);
  }
  // (hourly: sockets past their hour close; acked messages and sent copies past the retention are purged)
  async alarm() {
    const now = Date.now();
    for (const ws of this.ctx.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a && a.exp <= now) try { ws.close(4001, "expired"); } catch {}
    }
    const days = (await this.s.get("retention_days")) ?? 30;
    const cut = now - days * 86400000;
    const gone = [];
    for (const [k, r] of (await this.s.list({ prefix: "r:" })).entries()) if (r.done_ms && r.done_ms < cut) gone.push(k);
    for (const [k, s] of (await this.s.list({ prefix: "s:" })).entries()) if (s.sent_ms < cut) gone.push(k);
    for (let i = 0; i < gone.length; i += 128) await this.s.delete(gone.slice(i, i + 128));
    if (this.ctx.getWebSockets().length || (await this.s.list({ prefix: "r:", limit: 1 })).size) await this.s.setAlarm(now + HOUR);
  }
}
export { unb64u };
