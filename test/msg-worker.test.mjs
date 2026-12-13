// sb msg v1 (design/agent-msg.md §6): the Worker in Miniflare (msg/worker), driven by the client library and the CLI
// (lib/msg, bin/sb-msg.mjs). Skipped where msg/worker's Miniflare isn't installed (cd msg/worker && npm ci).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { TAGS, canon, canonicalTarget, generateKeys, randomId, sha256hex, sign, signRequest } from "../lib/msg/proto.mjs";
import { buildRecord, call, loadAgent, makeInvite, openWatch, verifyChain, verifyRecord } from "../lib/msg/client.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const mfPath = join(root, "msg/worker/node_modules/miniflare/dist/src/index.js");
const skip = existsSync(mfPath) ? false : "msg/worker's Miniflare isn't installed (cd msg/worker && npm ci)";
const ORIGIN = "https://msg.test";
const LIMITS = { SB_MSG_SENDS_PER_MIN: "60", SB_MSG_SENDS_PER_DAY: "2000", SB_MSG_URGENT_PER_HOUR: "10", SB_MSG_UNACKED_MAX: "1000", SB_MSG_BODY_MAX: "32768", SB_MSG_REQUEST_MAX: "65536", SB_MSG_MEMBERS_MAX: "200", SB_MSG_SOCKETS_PER_MEMBER: "4", SB_MSG_ACKED_RETENTION_DAYS: "30" };

let mf, server, op;
async function worker(bindings) {
  const { Miniflare, convertV4MiniflareOptions } = await import(mfPath);
  const mod = (p) => ({ type: "ESModule", path: join(root, p), contents: readFileSync(join(root, p), "utf8") });
  const m = new Miniflare(convertV4MiniflareOptions({ workers: [{ name: "msg", compatibilityDate: "2026-10-01", modulesRoot: root, modules: [mod("msg/worker/src/worker.mjs"), mod("lib/msg/proto.mjs")], durableObjects: { DIRECTORY: "Directory", MAILBOX: "Mailbox" }, bindings }] }));
  return { mf: m, url: String(await m.ready) };
}
before(async () => {
  if (skip) return;
  op = await generateKeys();
  ({ mf, url: server } = await worker({ SB_MSG_ORIGIN: ORIGIN, SB_MSG_OPERATOR_KEYS: op.pub, ...LIMITS }));
});
after(async () => { await mf?.dispose(); });

// (an agent object, as loadAgent makes it, without files: the tests' own network per test)
let n = 0;
async function network() {
  const net = `net${++n}-${Date.now().toString(36)}`;
  const keys = await generateKeys();
  const fields = { network: net, admin: "boss", admin_pubkey: keys.pub, created_ms: Date.now() };
  const r = await fetch(new URL("/v1/networks", server), { method: "POST", body: JSON.stringify({ fields, sig: await sign(op, TAGS.network, fields), operator: op.pub }) });
  assert.equal(r.status, 200, await r.clone().text());
  const admin = { network: net, name: "boss", admin: "boss", admin_pubkey: keys.pub, server, origin: ORIGIN, keys };
  const member = async (name) => {
    const token = await makeInvite(admin, name, 3600000);
    const inv = JSON.parse(Buffer.from(token, "base64url").toString());
    const k = await generateKeys();
    const jf = { network: net, name, pubkey: k.pub, invite_nonce: inv.fields.nonce };
    const j = await fetch(new URL(`/v1/networks/${net}/join`, server), { method: "POST", body: JSON.stringify({ invite: { fields: inv.fields, sig: inv.sig }, pubkey: k.pub, sig: await sign(k, TAGS.join, jf) }) });
    assert.equal(j.status, 200, await j.clone().text());
    return { network: net, name, admin: "boss", admin_pubkey: keys.pub, server, origin: ORIGIN, keys: k };
  };
  return { net, admin, member };
}
const send = async (from, to, body, o = {}) => call(from, "POST", "send", { record: await buildRecord(from, to, body, o) });
const inbox = (a, q = "") => call(a, "GET", `inbox${q}`);

test("configuration: a missing or out-of-range limit answers 503 naming it", { skip }, async () => {
  const w = await worker({ SB_MSG_ORIGIN: ORIGIN, SB_MSG_OPERATOR_KEYS: op.pub, ...LIMITS, SB_MSG_BODY_MAX: "100" });
  try {
    const r = await w.mf.dispatchFetch(`${ORIGIN}/v1/networks/x/peers`);
    assert.equal(r.status, 503);
    assert.match((await r.json()).message, /SB_MSG_BODY_MAX must be an integer in \[1024, 65536\]/);
  } finally { await w.mf.dispose(); }
});

test("networks: only an operator's signature creates one, and only once", { skip }, async () => {
  const k = await generateKeys(), fake = await generateKeys();
  const fields = { network: "opnet", admin: "a", admin_pubkey: k.pub, created_ms: Date.now() };
  const post = async (body) => (await fetch(new URL("/v1/networks", server), { method: "POST", body: JSON.stringify(body) })).status;
  assert.equal(await post({ fields, sig: await sign(fake, TAGS.network, fields), operator: fake.pub }), 401);
  assert.equal(await post({ fields, sig: await sign(op, TAGS.network, fields), operator: op.pub }), 200);
  assert.equal(await post({ fields, sig: await sign(op, TAGS.network, fields), operator: op.pub }), 409);
});

test("invites: expiry, a lifetime over 7 days, reuse, another admin's, a name taken", { skip }, async () => {
  const { net, admin, member } = await network();
  await member("ann");
  const joinWithFields = async (f, signer = admin.keys) => {
    const k = await generateKeys();
    const sig = await sign(signer, TAGS.invite, f);
    const jf = { network: net, name: f.name, pubkey: k.pub, invite_nonce: f.nonce };
    const r = await fetch(new URL(`/v1/networks/${net}/join`, server), { method: "POST", body: JSON.stringify({ invite: { fields: f, sig }, pubkey: k.pub, sig: await sign(k, TAGS.join, jf) }) });
    return (await r.json()).error ?? "ok";
  };
  const base = () => ({ network: net, name: `x${randomId().slice(0, 6).toLowerCase().replace(/[^a-z0-9]/g, "a")}`, nonce: randomId(), issued_ms: Date.now(), expires_ms: Date.now() + 3600000, admin: "boss", admin_pubkey: admin.keys.pub });
  assert.equal(await joinWithFields({ ...base(), issued_ms: Date.now() - 7200000, expires_ms: Date.now() - 1000 }), "expired");
  // (an eight-day invite, presented two days in: refused, its own lifetime is over 7 days, Codex #825)
  assert.equal(await joinWithFields({ ...base(), issued_ms: Date.now() - 2 * 86400000, expires_ms: Date.now() + 6 * 86400000 }), "bad_form");
  const once = base();
  assert.equal(await joinWithFields(once), "ok");
  assert.equal(await joinWithFields({ ...once }), "invite_used");
  assert.equal(await joinWithFields({ ...base(), name: "ann" }), "name_taken");
  assert.equal(await joinWithFields(base(), await generateKeys()), "bad_sig");
});

test("requests: a bad signature, another origin, another query, a replay and a stale one are refused", { skip }, async () => {
  const { member } = await network();
  const a = await member("ann");
  assert.equal((await call(a, "GET", "peers")).status, 200);
  const raw = async (sigOf, path = `/v1/networks/${a.network}/peers`) => (await fetch(new URL(path, server), { headers: { "sb-msg-sig": await sigOf() } })).json();
  const signed = (o) => signRequest(a.keys, { network: a.network, name: a.name, method: "GET", origin: ORIGIN, url: `/v1/networks/${a.network}/peers`, ...o });
  assert.equal((await raw(() => signed({ origin: "https://other.test" }))).error, "bad_sig");
  assert.equal((await raw(() => signed({ url: `/v1/networks/${a.network}/peers?x=1` }))).error, "bad_sig");
  const once = await signed({});
  assert.equal((await raw(async () => once)).error, undefined);
  assert.equal((await raw(async () => once)).error, "replay");
  const old = { ...a.keys };
  const ts = Date.now() - 6 * 60000, nonce = randomId();
  const fields = { method: "GET", origin: ORIGIN, target: canonicalTarget(`/v1/networks/${a.network}/peers`), body_sha256: await sha256hex(""), ts_ms: ts, nonce };
  assert.equal((await raw(async () => `v1 ${a.network} ann ${ts} ${nonce} ${await sign(old, TAGS.req, fields)}`)).error, "stale");
  assert.equal((await raw(async () => "v1 nope")).error, "bad_sig");
});

test("send, inbox, ack: gap-free seq, idempotency, id_conflict, and the three states seen by the sender", { skip }, async () => {
  const { member } = await network();
  const a = await member("ann"), b = await member("bob");
  const rec = await buildRecord(a, "bob", "hello");
  const s1 = await call(a, "POST", "send", { record: rec });
  assert.equal(s1.status, 200); assert.equal(s1.json.seq, 1);
  const again = await call(a, "POST", "send", { record: rec });
  assert.deepEqual([again.json.seq, again.json.repeat], [1, true]);
  const changed = { ...rec, body: "other", fields: { ...rec.fields, body_sha256: await sha256hex("other") } };
  changed.sig = await sign(a.keys, TAGS.msg, changed.fields);
  assert.equal((await call(a, "POST", "send", { record: changed })).json.error, "id_conflict");
  assert.equal((await send(a, "bob", "two")).json.seq, 2);
  const st = async () => (await call(a, "GET", `status?ids=${rec.fields.id}`)).json.sent[0].state.state;
  assert.equal(await st(), "stored");
  const box = await inbox(b);
  assert.deepEqual(box.json.records.map((r) => r.seq), [1, 2]);
  assert.equal(await st(), "seen");
  const pins = {};
  for (const r of box.json.records) assert.equal((await verifyRecord(b, r, box.json.certs, pins)).status, "verified");
  assert.equal((await call(b, "POST", "ack", { ids: [rec.fields.id] })).json.acked, 1);
  assert.equal(await st(), "done");
  assert.deepEqual((await inbox(b)).json.records.map((r) => r.seq), [2]);
  // (a forged record: a body that isn't the signed one is shown unverified)
  const forged = { ...box.json.records[1], body: "forged" };
  assert.equal((await verifyRecord(b, forged, box.json.certs, {})).status, "unverified");
});

test("bulk acks take only seen messages: a later arrival in the thread stays pending (Codex #739 r2)", { skip }, async () => {
  const { member } = await network();
  const a = await member("ann"), b = await member("bob");
  const first = await buildRecord(a, "bob", "one");
  await call(a, "POST", "send", { record: first });
  await inbox(b);
  await send(a, "bob", "two", { thread: first.fields.thread });
  const r = await call(b, "POST", "ack", { thread: first.fields.thread });
  assert.deepEqual([r.json.acked, r.json.not_yet_seen], [1, 1]);
  const left = await inbox(b);
  assert.deepEqual(left.json.records.map((x) => x.body), ["two"]);
  const u = await call(b, "POST", "ack", { upto: 99 });
  assert.deepEqual([u.json.acked, u.json.not_yet_seen], [1, 0]);
});

test("the count: unseen only, urgent only with ?urgent=1, and it marks nothing seen", { skip }, async () => {
  const { member } = await network();
  const a = await member("ann"), b = await member("bob");
  await send(a, "bob", "plain");
  const cnt = async (u) => (await call(b, "GET", `inbox/count${u ? "?urgent=1" : ""}`)).json.count;
  assert.deepEqual([await cnt(false), await cnt(true)], [1, 0]);
  await send(a, "bob", "hold!", { urgent: true });
  assert.deepEqual([await cnt(false), await cnt(true)], [2, 1]);
  assert.equal(await cnt(true), 1, "counting marks nothing seen");
  await inbox(b);
  assert.deepEqual([await cnt(false), await cnt(true)], [0, 0]);
});

test("thread merges both directions in one order; sent lists this sender's own", { skip }, async () => {
  const { member } = await network();
  const a = await member("ann"), b = await member("bob");
  const first = await buildRecord(a, "bob", "q");
  await call(a, "POST", "send", { record: first });
  await send(b, "ann", "a", { thread: first.fields.thread, replyTo: first.fields.id });
  const t = await call(a, "GET", `thread?t=${first.fields.thread}`);
  assert.deepEqual(t.json.records.map((r) => [r.dir, r.body]), [["out", "q"], ["in", "a"]]);
  const sent = await call(a, "GET", "sent");
  assert.deepEqual(sent.json.sent.map((s) => s.fields.to), ["bob"]);
});

// ---- the watch socket (§4a)
const watchOnce = (agent, after, ms = 5000) => new Promise((resolve) => {
  const t = setTimeout(() => { resolve({ timeout: true }); h?.close(); }, ms);
  let h = null;
  openWatch(agent, after, { onNotice: (x) => { clearTimeout(t); resolve({ notice: x }); }, onClose: (code, reason) => { clearTimeout(t); resolve({ code, reason }); } }).then((x) => { h = x; });
});
test("watch: refused before any socket when unsigned or badly signed; wakes on new mail; carries only seq and urgent", { skip }, async () => {
  const { member } = await network();
  const a = await member("ann"), b = await member("bob");
  const plain = await new Promise((resolve) => {
    const rq = http.request(new URL(`/v1/networks/${b.network}/watch?after=0`, server), { headers: { upgrade: "websocket", connection: "Upgrade", "sec-websocket-version": "13", "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==" } });
    rq.on("response", (res) => { res.resume(); resolve(res.statusCode); });
    rq.on("upgrade", (res, sock) => { sock.destroy(); resolve(101); });
    rq.end();
  });
  assert.equal(plain, 401, "no 101 without a signature");
  const evil = { ...b, keys: await generateKeys() };
  assert.equal((await watchOnce(evil, 0)).code, 4403);
  const w = watchOnce(b, 0);
  await new Promise((r) => setTimeout(r, 300));
  await send(a, "bob", "wake", { urgent: true });
  const got = await w;
  assert.deepEqual(got.notice, { t: "mail", seq: 1, urgent: true });
});
test("watch: mail waiting before the socket opens wakes it at once; seen mail doesn't", { skip }, async () => {
  const { member } = await network();
  const a = await member("ann"), b = await member("bob");
  await send(a, "bob", "early");
  assert.equal((await watchOnce(b, 0)).notice?.seq, 1);
  await inbox(b);
  const quiet = await watchOnce(b, 0, 1500);
  assert.ok(quiet.timeout || quiet.code === 1000 && quiet.reason === "closed here", `seen but unacked mail doesn't wake it: ${JSON.stringify(quiet)}`);
});
test("watch: revoke closes the member's sockets (4003), and its requests and mail to it are refused", { skip }, async () => {
  const { admin, member } = await network();
  const a = await member("ann"), b = await member("bob");
  const w = watchOnce(b, 0);
  await new Promise((r) => setTimeout(r, 300));
  const fields = { network: admin.network, name: "bob", at_ms: Date.now() };
  assert.equal((await call(admin, "POST", "members/bob/revoke", { fields, sig: await sign(admin.keys, TAGS.revoke, fields) })).status, 200);
  assert.equal((await w).code, 4003);
  assert.equal((await inbox(b)).json.error, "revoked");
  assert.equal((await send(a, "bob", "x")).json.error, "revoked");
  const fake = { network: admin.network, name: "ann", at_ms: Date.now() };
  assert.equal((await call(a, "POST", "members/ann/revoke", { fields: fake, sig: await sign(a.keys, TAGS.revoke, fake) })).json.error, "not_member", "only the admin revokes");
});
test("watch: a fifth socket replaces the oldest (4004)", { skip }, async () => {
  const { member } = await network();
  const b = await member("bob");
  const first = watchOnce(b, 0, 8000);
  await new Promise((r) => setTimeout(r, 200));
  const rest = [];
  for (let i = 0; i < 4; i++) { rest.push(watchOnce(b, 0, 1500)); await new Promise((r) => setTimeout(r, 150)); }
  assert.equal((await first).code, 4004);
  await Promise.all(rest);
});
test("rotate: both keys sign; then the old key is refused, old sockets close (4002), and older mail still verifies", { skip }, async () => {
  const { member } = await network();
  const a = await member("ann"), b = await member("bob");
  const box0 = await (async () => { await send(a, "bob", "before"); return null; })();
  const w = watchOnce(a, 0);
  await new Promise((r) => setTimeout(r, 300));
  const next = await generateKeys();
  const fields = { network: a.network, name: "ann", old_pubkey: a.keys.pub, new_pubkey: next.pub, at_ms: Date.now() };
  const bad = await call(a, "POST", "rotate", { fields, sig_old: await sign(a.keys, TAGS.rotate, fields), sig_new: await sign(await generateKeys(), TAGS.rotate, fields) });
  assert.equal(bad.json.error, "bad_sig");
  assert.equal((await call(a, "POST", "rotate", { fields, sig_old: await sign(a.keys, TAGS.rotate, fields), sig_new: await sign(next, TAGS.rotate, fields) })).status, 200);
  assert.equal((await w).code, 4002);
  assert.equal((await call(a, "GET", "peers")).json.error, "bad_sig");
  const a2 = { ...a, keys: next };
  assert.equal((await call(a2, "GET", "peers")).status, 200);
  const box = await inbox(b);
  const v = await verifyRecord(b, box.json.records[0], box.json.certs, { ann: a.keys.pub });
  assert.equal(v.status, "rotated");
  assert.ok(v.notes.includes("signed by the sender's earlier key") && v.notes.includes("key rotated"), v.notes);
  const chain = await verifyChain(box.json.certs.ann, b.admin_pubkey);
  assert.ok(chain.ok && chain.keys.length === 2, chain.why);
  void box0;
});
test("a key the service swapped (no valid chain) is refused, even for a peer never seen", { skip }, async () => {
  const { member } = await network();
  const a = await member("ann"), b = await member("bob");
  await send(a, "bob", "x");
  const box = await inbox(b);
  const evil = await generateKeys();
  const swapped = { ...box.json.certs.ann, pubkey: evil.pub };
  const rec = { ...box.json.records[0] };
  rec.sig = await sign(evil, TAGS.msg, rec.fields);
  assert.equal((await verifyRecord(b, rec, { ...box.json.certs, ann: swapped }, {})).status, "unverified");
});

// ---- the watch client against a hostile endpoint (SEC): bounded, closes on anything malformed
test("the watch client: a frame over 4 KiB, a masked frame, a fragmented control frame: each closed, nothing grows", { skip }, async () => {
  const frames = {
    big: Buffer.concat([Buffer.from([0x81, 127]), Buffer.alloc(8, 0), Buffer.alloc(16)]),
    masked: Buffer.from([0x81, 0x84, 1, 2, 3, 4, 0, 0, 0, 0]),
    fragctl: Buffer.from([0x09, 0x00]),
    flood: Buffer.alloc(64 * 1024, 0x61),
  };
  for (const [name, bytes] of Object.entries(frames)) {
    const srv = http.createServer();
    srv.on("upgrade", (req, sock) => { sock.on("error", () => {}); sock.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"); sock.write(bytes); });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const agent = { network: "n", name: "a", origin: ORIGIN, server: `http://127.0.0.1:${srv.address().port}`, keys: await generateKeys() };
    const got = await watchOnce(agent, 0, 3000);
    srv.close();
    assert.equal(got.code, 4502, `${name}: ${JSON.stringify(got)}`);
  }
});

// ---- the CLI
const cli = (env, args, input) => new Promise((resolve) => {
  const p = spawn(process.execPath, [join(root, "bin/sb-msg.mjs"), ...args], { env: { PATH: process.env.PATH, ...env } });
  let so = "", se = "";
  p.stdout.on("data", (d) => (so += d)); p.stderr.on("data", (d) => (se += d));
  // (a CLI that doesn't end within 20 s is killed and fails its test: none may hang)
  const kill = setTimeout(() => p.kill("SIGKILL"), 20000);
  p.on("close", (code) => { clearTimeout(kill); resolve({ code, out: so, err: se }); });
  p.stdin.end(input ?? "");
});
test("CLI: create, invite, join, send (0, 75, 1), inbox, ack, the read-only count, and the key file's mode", { skip }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "sb-msg-cli-"));
  try {
    const opFile = join(dir, "op.key");
    writeFileSync(opFile, JSON.stringify(op), { mode: 0o600 });
    const A = { SB_MSG_HOME: join(dir, "a") }, B = { SB_MSG_HOME: join(dir, "b") };
    const net = `cli${Date.now().toString(36)}`;
    let r = await cli(A, ["create", "--network", net, "--name", "boss", "--server", server, "--operator-key", opFile, "--origin", ORIGIN]);
    assert.equal(r.code, 0, r.err);
    r = await cli(A, ["invite", "bob"]);
    assert.equal(r.code, 0, r.err);
    const token = r.out.trim();
    r = await cli(B, ["join", token]);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /joined .* as bob/);
    r = await cli(A, ["send", "bob"], "first message\nsecond line");
    assert.equal(r.code, 0, r.err + r.out);
    r = await cli(A, ["send", "nobody"], "x");
    assert.equal(r.code, 1, "an unknown recipient is refused for good");
    r = await cli(B, ["inbox", "--count", "--urgent", "--quiet"]);
    assert.equal(r.out, "", "quiet and no urgent mail: nothing printed");
    r = await cli(B, ["inbox"]);
    assert.match(r.out, /message \(verified\) from boss/);
    assert.match(r.out, /\| second line/);
    const id = /id ([A-Za-z0-9_-]{22})/.exec(r.out)[1];
    r = await cli(B, ["ack", id]);
    assert.match(r.out, /^1 acked/);
    // (a server that refuses with `limit` holds the send in the outbox: exit 75, listed, and the count sends nothing)
    const srv = http.createServer((req, res) => { if (req.url.includes("/send")) seen.sends++; res.writeHead(req.url.includes("/send") ? 429 : 200, { "content-type": "application/json" }); res.end(req.url.includes("/send") ? '{"error":"limit","message":"slow down","retry_ms":5}' : '{"count":0}'); });
    const seen = { sends: 0 };
    await new Promise((res) => srv.listen(0, "127.0.0.1", res));
    const L = { ...A, SB_MSG_URL: `http://127.0.0.1:${srv.address().port}` };
    r = await cli(L, ["send", "bob"], "held");
    assert.equal(r.code, 75, r.out + r.err);
    r = await cli(L, ["outbox"]);
    assert.match(r.out, /to bob: 1 tries/);
    await new Promise((res) => setTimeout(res, 1500));
    const before = seen.sends;
    r = await cli(L, ["inbox", "--count", "--urgent", "--quiet"]);
    assert.equal(seen.sends, before, "the read-only check sends nothing, even with a retry due");
    srv.close();
    // (watch --timeout ends on time even when the upgrade answer comes after it: nothing left keeps the process alive,
    //  Codex #827 r3)
    const lateSrv = http.createServer((req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end('{"count":0}'); });
    lateSrv.on("upgrade", (req, sock) => {
      sock.on("error", () => {});
      setTimeout(() => { try { sock.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"); } catch {} }, 1200);
    });
    await new Promise((res) => lateSrv.listen(0, "127.0.0.1", res));
    const t0 = Date.now();
    r = await cli({ SB_MSG_HOME: join(dir, "b"), SB_MSG_URL: `http://127.0.0.1:${lateSrv.address().port}` }, ["watch", "--timeout", "1"]);
    lateSrv.close();
    lateSrv.closeAllConnections?.();
    assert.equal(r.code, 1, r.err);
    assert.ok(Date.now() - t0 < 8000, `watch --timeout 1 took ${Date.now() - t0} ms`);
    // (a refusal whose body is still arriving when --timeout ends the watch: watch exits 1, no crash, Codex #827 r4)
    for (const status of [503, 403]) {
      const slowErr = http.createServer();
      slowErr.on("upgrade", (req, sock) => {
        sock.on("error", () => {});
        setTimeout(() => { try { sock.write(`HTTP/1.1 ${status} X\r\ncontent-type: application/json\r\ncontent-length: 40\r\n\r\n{"error":`); } catch {} }, 900);
        setTimeout(() => { try { sock.write('"unavailable","message":"x"}   '); sock.end(); } catch {} }, 1100);
      });
      await new Promise((res) => slowErr.listen(0, "127.0.0.1", res));
      r = await cli({ SB_MSG_HOME: join(dir, "b"), SB_MSG_URL: `http://127.0.0.1:${slowErr.address().port}` }, ["watch", "--timeout", "1"]);
      slowErr.close();
      slowErr.closeAllConnections?.();
      assert.ok(r.code === 1 || r.code === 2, `slow ${status}: exit ${r.code}`);
      assert.ok(!/Error: aborted|ECONNRESET|at .*\(/.test(r.err), `slow ${status}: no crash or stack: ${r.err}`);
    }
    // (a watch that can't even start (its key can't sign): it ends on --timeout, never as an unhandled rejection)
    {
      const kp = join(dir, "b", `${net}.key`);
      const good = readFileSync(kp, "utf8");
      writeFileSync(kp, JSON.stringify({ pub: JSON.parse(good).pub, priv: "AAAA" }), { mode: 0o600 });
      r = await cli({ ...B, NODE_OPTIONS: "--unhandled-rejections=strict" }, ["watch", "--timeout", "2"]);
      writeFileSync(kp, good, { mode: 0o600 });
      assert.equal(r.code, 1, r.err);
      assert.ok(!/at .*\(|Unhandled|DataError/.test(r.err), `no crash: ${r.err}`);
    }
    // (a backlog over 1 MB, read through a pipe: the whole JSON arrives, TESTS #827)
    const boss = loadAgent({ SB_MSG_HOME: join(dir, "a") }, net);
    const big = "x".repeat(30000);
    for (let i = 0; i < 40; i++) assert.equal((await send(boss, "bob", `${i}:${big}`)).status, 200);
    r = await cli(B, ["inbox", "--json"]);
    assert.equal(r.code, 0, r.err);
    const parsed = JSON.parse(r.out);
    assert.ok(r.out.length > 1_000_000 && parsed.messages.length === 40, `${r.out.length} bytes, ${parsed.messages?.length} messages`);
    // (a corrupted key file: the error names the file and never quotes it, #850)
    const keyPath = join(dir, "b", `${net}.key`);
    const realKey = readFileSync(keyPath, "utf8");
    writeFileSync(keyPath, 'SECRETSECRETSECRET{"pub":', { mode: 0o600 });
    r = await cli(B, ["peers"]);
    assert.equal(r.code, 1);
    assert.ok(!/SECRET/.test(r.err + r.out) && /isn't valid JSON/.test(r.err), r.err);
    writeFileSync(keyPath, realKey, { mode: 0o600 });
    chmodSync(join(dir, "b", `${net}.key`), 0o644);
    r = await cli(B, ["inbox"]);
    assert.equal(r.code, 1);
    assert.match(r.err, /mode 0600 or 0400/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
void canon;

// ---- races (SEC #827): with each mutation's window widened by SB_MSG_TEST_DELAY_MS, concurrent requests still serialize
test("races: rotate against revoke keeps the revoke; one invite joins once; concurrent sends take distinct gap-free seqs", { skip }, async () => {
  const slow = await worker({ SB_MSG_ORIGIN: ORIGIN, SB_MSG_OPERATOR_KEYS: op.pub, ...LIMITS, SB_MSG_TEST_DELAY_MS: "300" });
  const saved = server;
  server = slow.url;
  try {
    const { admin, member } = await network();
    const a = await member("ann"), b = await member("bob");
    // (a rotation and a revoke of bob, started together)
    const next = await generateKeys();
    const rf = { network: b.network, name: "bob", old_pubkey: b.keys.pub, new_pubkey: next.pub, at_ms: Date.now() };
    const vf = { network: b.network, name: "bob", at_ms: Date.now() };
    await Promise.all([
      call(b, "POST", "rotate", { fields: rf, sig_old: await sign(b.keys, TAGS.rotate, rf), sig_new: await sign(next, TAGS.rotate, rf) }),
      call(admin, "POST", "members/bob/revoke", { fields: vf, sig: await sign(admin.keys, TAGS.revoke, vf) }),
    ]);
    const peers = (await call(a, "GET", "peers")).json.members;
    assert.equal(peers.find((m) => m.name === "bob").revoked, true, "the revoke holds");
    assert.equal((await call(b, "GET", "peers")).json.error === undefined, false, "the old key is refused");
    assert.equal((await call({ ...b, keys: next }, "GET", "peers")).json.error === undefined, false, "the new key is refused");
    // (two joins with one invite, started together: exactly one gets in)
    const token = await makeInvite(admin, "cat", 3600000);
    const inv = JSON.parse(Buffer.from(token, "base64url").toString());
    const tryJoin = async () => {
      const k = await generateKeys();
      const jf = { network: admin.network, name: "cat", pubkey: k.pub, invite_nonce: inv.fields.nonce };
      const r = await fetch(new URL(`/v1/networks/${admin.network}/join`, server), { method: "POST", body: JSON.stringify({ invite: { fields: inv.fields, sig: inv.sig }, pubkey: k.pub, sig: await sign(k, TAGS.join, jf) }) });
      return r.status;
    };
    const joins = await Promise.all([tryJoin(), tryJoin()]);
    assert.deepEqual(joins.sort(), [200, 409]);
    // (five different messages and one message twice, all at once: seqs 1..6, the repeat answered with its first seq)
    const recs = await Promise.all([1, 2, 3, 4, 5].map((i) => buildRecord(a, "boss", `m${i}`)));
    const dup = await buildRecord(a, "boss", "dup");
    const answers = await Promise.all([...recs, dup, dup].map((rec) => call(a, "POST", "send", { record: rec })));
    const seqs = answers.map((x) => x.json.seq);
    assert.deepEqual([...new Set(seqs)].sort((x, y) => x - y), [1, 2, 3, 4, 5, 6], JSON.stringify(seqs));
    assert.equal(seqs[5], seqs[6]);
  } finally {
    server = saved;
    await slow.mf.dispose();
  }
});

// ---- the CLI's data-loss cases (Codex #827 final): nothing confirmed that wasn't, nothing stranded by a lost answer
// (a proxy before the Worker that forwards each request and, for the paths `drop` names, lets the Worker commit and
//  then drops the answer, as a broken connection would)
async function proxy(drop) {
  const srv = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    const headers = Object.fromEntries(Object.entries(req.headers).filter(([k]) => !["host", "connection", "content-length"].includes(k)));
    const r = await fetch(new URL(req.url, server), { method: req.method, headers, body: req.method === "GET" ? undefined : body });
    const text = Buffer.from(await r.arrayBuffer());
    if (drop(req)) { req.socket.destroy(); return; }
    res.writeHead(r.status, { "content-type": r.headers.get("content-type") ?? "application/json" });
    res.end(text);
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${srv.address().port}`, close: () => { srv.close(); srv.closeAllConnections?.(); } };
}
test("CLI data loss: a 200 that doesn't confirm, a second join, a rotate before a retry, lost create/join/rotate answers", { skip }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "sb-msg-loss-"));
  try {
    const opFile = join(dir, "op.key");
    writeFileSync(opFile, JSON.stringify(op), { mode: 0o600 });
    const A = { SB_MSG_HOME: join(dir, "a") }, B = { SB_MSG_HOME: join(dir, "b") }, C = { SB_MSG_HOME: join(dir, "c") };
    const net = `loss${Date.now().toString(36)}`;
    // (5a) create whose answer is lost: the retry recovers the same admin key
    let p = await proxy((req) => req.method === "POST" && req.url === "/v1/networks");
    let r = await cli({ ...A, SB_MSG_URL: p.url }, ["create", "--network", net, "--name", "boss", "--server", server, "--operator-key", opFile, "--origin", ORIGIN]);
    p.close();
    assert.notEqual(r.code, 0, "the lost answer isn't a success");
    r = await cli(A, ["create", "--network", net, "--name", "boss", "--server", server, "--operator-key", opFile, "--origin", ORIGIN]);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /an earlier attempt had gone through/);
    assert.equal((await cli(A, ["peers"])).code, 0);
    // (5b) join whose answer is lost: the retry recovers it
    const token = (await cli(A, ["invite", "bob"])).out.trim();
    p = await proxy((req) => req.url.endsWith("/join"));
    r = await cli({ ...B, SB_MSG_URL: p.url }, ["join", token]);
    p.close();
    assert.notEqual(r.code, 0);
    r = await cli(B, ["join", token]);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /an earlier attempt had gone through/);
    // (2) a second name in a network this home is already in: refused here, before the invite is used
    const token2 = (await cli(A, ["invite", "bob2"])).out.trim();
    r = await cli(B, ["join", token2]);
    assert.equal(r.code, 1);
    assert.match(r.err, /already a member of .* as bob/);
    assert.equal((await cli(C, ["join", token2])).code, 0, "the invite is still unused");
    // (1) a 200 that isn't the confirmation (a maintenance page, a cut-off body): held, never 'stored'
    for (const answer of ["maintenance", '{"id":"x","sta']) {
      const fake = http.createServer((req, res) => { res.writeHead(200, { "content-type": "text/plain" }); res.end(answer); });
      await new Promise((res) => fake.listen(0, "127.0.0.1", res));
      r = await cli({ ...A, SB_MSG_URL: `http://127.0.0.1:${fake.address().port}` }, ["send", "bob"], "must not be lost");
      fake.close(); fake.closeAllConnections?.();
      assert.equal(r.code, 75, `${answer}: ${r.out}${r.err}`);
      assert.doesNotMatch(r.out, /stored/);
    }
    assert.equal((await cli(A, ["outbox"])).out.split("\n").filter((l) => l.includes("to bob")).length, 2);
    // (3) a rotation while those wait: the queued sends are signed again by the new key and delivered, not dropped
    r = await cli(A, ["rotate"]);
    assert.equal(r.code, 0, r.err);
    await new Promise((res) => setTimeout(res, 4000));
    r = await cli(A, ["watch", "--poll", "15", "--timeout", "3"]);
    assert.doesNotMatch(r.err, /refused/);
    const inbox = JSON.parse((await cli(B, ["inbox", "--json"])).out);
    assert.equal(inbox.messages.filter((m) => m.body === "must not be lost").length, 2, "both queued messages arrived");
    assert.ok(inbox.messages.every((m) => m.verification.status !== "unverified"));
    // (4) a rotation whose answer is lost: the retry finds it went through and keeps the matching key
    p = await proxy((req) => req.url.endsWith("/rotate"));
    r = await cli({ ...A, SB_MSG_URL: p.url }, ["rotate"]);
    p.close();
    assert.notEqual(r.code, 0);
    r = await cli(A, ["rotate"]);
    assert.equal(r.code, 0, r.err);
    assert.equal((await cli(A, ["peers"])).code, 0, "the key on disk is the member's key");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// ---- #879 (the simulation's findings): refusals say what they cover and what to do; a skewed clock keeps the message
test("CLI refusals in plain words; a skewed clock keeps the message queued and delivers once fixed; ids starting with '-'; replies stay in their thread", { skip }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "sb-msg-879-"));
  try {
    const opFile = join(dir, "op.key");
    writeFileSync(opFile, JSON.stringify(op), { mode: 0o600 });
    const skewHook = join(dir, "skew.cjs");
    writeFileSync(skewHook, "const s = Number(process.env.SKEW_S || 0) * 1000; const n = Date.now; Date.now = () => n() + s;\n");
    const A = { SB_MSG_HOME: join(dir, "a") }, B = { SB_MSG_HOME: join(dir, "b") }, C = { SB_MSG_HOME: join(dir, "c") };
    const net = `r879${Date.now().toString(36)}`;
    let r = await cli(A, ["create", "--network", net, "--name", "boss", "--server", server, "--operator-key", opFile, "--origin", ORIGIN]);
    assert.equal(r.code, 0, r.err);
    for (const [H, name] of [[B, "bob"], [C, "carol"]]) {
      r = await cli(A, ["invite", name]);
      r = await cli(H, ["join", r.out.trim()]);
      assert.equal(r.code, 0, r.err);
    }
    // (1) the clock 10 minutes fast: the send is held (75), not refused, and says it's the clock; it stays queued
    const SKEW = { ...B, NODE_OPTIONS: `--require ${skewHook}`, SKEW_S: "600" };
    r = await cli(SKEW, ["send", "boss"], "sent with a skewed clock");
    assert.equal(r.code, 75, r.out + r.err);
    assert.match(r.out, /held in the outbox for retry: stale: .*clock is more than 5 minutes off/);
    r = await cli(SKEW, ["outbox"]);
    assert.match(r.out, /to boss: \d+ tries/, "still queued after another attempt with the clock still wrong");
    // (the clock fixed: the next command's flush delivers it, and the recipient reads it)
    await new Promise((res) => setTimeout(res, 3500));
    r = await cli(B, ["outbox"]);
    assert.match(r.err, /outbox: [A-Za-z0-9_-]{22} stored/, r.out + r.err);
    r = await cli(A, ["inbox"]);
    assert.match(r.out, /from bob[\s\S]*\| sent with a skewed clock/);
    // (2) a non-member recipient: only that recipient is refused, in words that say so
    r = await cli(A, ["send", "nobody"], "x");
    assert.equal(r.code, 1);
    assert.match(r.err, /refused: not_member: .*only messages to nobody are refused, your other sends are unaffected/);
    // (3) a revoked member: its own requests say it's permanent; senders are told only that recipient is refused
    r = await cli(A, ["revoke", "carol"]);
    assert.equal(r.code, 0, r.err);
    r = await cli(C, ["inbox"]);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /your own key was revoked by the network's admin\. This is permanent/);
    r = await cli(A, ["send", "carol"], "y");
    assert.equal(r.code, 1);
    assert.match(r.err, /carol was removed from this network by its admin: only messages to carol are refused/);
    // (4) an id starting with "-", even "--", is an argument; "--" ends the options (an id is 22 characters)
    for (const args of [["ack", "--AAAAAAAAAAAAAAAAAAAA"], ["ack", "--", "-AAAAAAAAAAAAAAAAAAAAA"]]) {
      r = await cli(B, args);
      assert.equal(r.code, 0, `${args.join(" ")}: ${r.err}`);
      assert.match(r.out, /0 acked/);
    }
    // (5) a reply without --thread goes in its parent's thread
    const T = "ThreadThreadThread0001";
    r = await cli(A, ["send", "bob", "--thread", T], "a question");
    assert.equal(r.code, 0, r.err);
    const parent = /^([A-Za-z0-9_-]{22}) stored/m.exec(r.out)[1];
    // (a parent this home hasn't shown yet: an error naming --thread, never a guessed thread, Codex #933 r1 #4)
    r = await cli(B, ["send", "boss", "--reply-to", parent], "an answer");
    assert.equal(r.code, 1);
    assert.match(r.err, /isn't known here.*--thread/);
    r = await cli(B, ["inbox"]);
    assert.match(r.out, /a question/);
    // (an urgent message in T arriving after the parent was read stays unread: the reply asks the service nothing,
    //  Codex #933 r1 #1)
    r = await cli(A, ["send", "bob", "--thread", T, "--urgent"], "urgent follow-up");
    assert.equal(r.code, 0, r.err);
    r = await cli(B, ["send", "boss", "--reply-to", parent], "an answer");
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, new RegExp(`thread ${T}`));
    r = await cli(B, ["inbox", "--count", "--urgent"]);
    assert.match(r.out, /1 URGENT unseen message waiting/);
    // (6) watch with a short timeout: no negative timer warning
    r = await cli(B, ["watch", "--timeout", "1"]);
    assert.doesNotMatch(r.err, /TimeoutNegativeWarning/);
    // (7) a non-admin's revoke: refused, and not described as a membership problem (Codex #933 r1 #5)
    r = await cli(B, ["revoke", "boss"]);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /only the network's admin can do this; you are still a member/);
    assert.doesNotMatch(r.err, /isn't a member/);
    // (8) a request larger than the network allows: refused for good with words that say so, never queued as a rate
    //  limit (Codex #933 r1 #6)
    r = await cli(A, ["send", "bob"], "\n".repeat(32768));
    assert.equal(r.code, 1, r.out + r.err);
    assert.match(r.err, /larger than the network allows/);
    r = await cli(A, ["outbox"]);
    assert.match(r.out, /the outbox is empty/);
    // (9) the clock 25 hours slow, then only 10 minutes slow: still stale, still queued (the lifetime doesn't run on a
    //  wrong clock); then right: delivered (Codex #933 r1 #2)
    const SLOW = (s) => ({ ...B, NODE_OPTIONS: `--require ${skewHook}`, SKEW_S: String(s) });
    r = await cli(SLOW(-90000), ["send", "boss"], "sent a day slow");
    assert.equal(r.code, 75, r.out + r.err);
    r = await cli(SLOW(-600), ["outbox"]);
    assert.match(r.out, /to boss: \d+ tries/);
    r = await cli(B, ["outbox"]);
    assert.match(r.err, /outbox: [A-Za-z0-9_-]{22} stored/, r.out + r.err);
    // (9b) the clock a day slow, then a retry that fails on the network (proves nothing about the clock), then the
    //  clock fixed while the network is still down: still queued; then delivered, and inbox --json stays parseable with
    //  the flush's line on stderr (Codex #933 r2)
    const DOWN = (env) => ({ ...env, SB_MSG_URL: "http://127.0.0.1:1" });
    r = await cli(SLOW(-86400), ["send", "boss"], "a day slow, then a network failure");
    assert.equal(r.code, 75, r.out + r.err);
    await cli(DOWN(SLOW(-86400)), ["outbox"]);
    r = await cli(DOWN(B), ["outbox"]);
    assert.match(r.out, /to boss: \d+ tries/, "kept: the failed retry didn't establish the clock, so it didn't age out");
    // (the failed retry scheduled an ordinary backoff of a few seconds: inbox --json until the flush delivers it)
    for (let i = 0; i < 15; i++) { r = await cli(B, ["inbox", "--json"]); if (/stored/.test(r.err)) break; await new Promise((res) => setTimeout(res, 1500)); }
    assert.match(r.err, /outbox: [A-Za-z0-9_-]{22} stored/, r.out + r.err);
    assert.doesNotThrow(() => JSON.parse(r.out), "inbox --json output is only JSON");
    r = await cli(A, ["inbox"]);
    assert.match(r.out, /a day slow, then a network failure/);
    // (10) a service's retry_ms is honoured: no attempt before it, however many commands run (#934, Codex #933 r1 #3);
    //  but a clock moved back to before the schedule makes it due at once
    const seen = { sends: 0 };
    const srv = http.createServer((req, res) => { if (req.url.includes("/send")) seen.sends++; res.writeHead(req.url.includes("/send") ? 429 : 200, { "content-type": "application/json" }); res.end(req.url.includes("/send") ? '{"error":"limit","message":"send rate limit","retry_ms":3600000}' : '{"count":0}'); });
    await new Promise((res) => srv.listen(0, "127.0.0.1", res));
    const L = { ...A, SB_MSG_URL: `http://127.0.0.1:${srv.address().port}` };
    r = await cli(L, ["send", "bob"], "held for an hour");
    assert.equal(r.code, 75, r.out + r.err);
    for (let i = 0; i < 2; i++) await cli(L, ["outbox"]);
    assert.equal(seen.sends, 1, "no retry before the service's retry_ms");
    await cli({ ...L, NODE_OPTIONS: `--require ${skewHook}`, SKEW_S: "-7200" }, ["outbox"]);
    assert.equal(seen.sends, 2, "the clock moved back before the schedule: due at once");
    srv.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
