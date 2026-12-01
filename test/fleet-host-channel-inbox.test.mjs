// The channel's inbox bridge (lib/fleet/host/channel-inbox.mjs; fleet reachability r2.2 #5) on temp state dirs: a chat
// message written as one 0600 inbox file with the caller's verified sender, never the payload's; a message the host
// would ignore refused with nothing written; the receipt (removed: delivered, moved: refused); the replies tail (no file
// yet, partial lines, malformed and oversized lines skipped, order, resume without re-emitting); the abort; attachChat
// over a fake browser session, a peer's refused, and everything stopped by the session's close.
import assert from "node:assert/strict";
import fs, { mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { newId } from "../lib/fleet/index.mjs";
import { BODY_MAX, appendLine } from "../lib/fleet/host/user-turns.mjs";
import { LINE_MAX, PLAINTEXT_MAX, attachChat, deliverChat, m0Codec, receipt, tailReplies } from "../lib/fleet/host/channel-inbox.mjs";
import { userDeps } from "../lib/fleet/host/user-mode.mjs";

const POLL = 5;
const DEVICE = { kind: "human", name: "laptop (Firefox)" };
const until = async (f, ms = 5000) => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => { setTimeout(r, 5); }); } };

function setup(t) {
  const s = mkdtempSync(join(tmpdir(), "sb-channel-inbox-"));
  fs.chmodSync(s, 0o700);
  t.after(() => rmSync(s, { recursive: true, force: true }));
  const agent = newId();
  const inbox = join(s, "inbox", agent);
  const files = () => { try { return readdirSync(inbox).filter((n) => n.endsWith(".json")); } catch { return []; } };
  const home = join(s, "agents", agent);
  const replies = join(home, "replies.jsonl");
  const append = (text) => { fs.mkdirSync(home, { recursive: true, mode: 0o700 }); appendLine(replies, text); };
  return { s, agent, inbox, files, home, replies, append };
}

/** A tail that collects into `got` until aborted; resolves its { offset, skipped }. */
function tail(x, o = {}) {
  const ac = new AbortController(), got = [], skips = [];
  const p = tailReplies(x.s, x.agent, { pollMs: POLL, signal: ac.signal, onLine: (obj, next) => got.push({ obj, next }), onSkip: (why) => skips.push(why), ...o });
  return { ac, got, skips, p };
}

test("a chat message: one 0600 file, the verified sender, built as sendLocal writes it", (t) => {
  const x = setup(t);
  const r = deliverChat(x.s, x.agent, { thread: "t-1", body: "hello" }, DEVICE);
  assert.ok(Number.isSafeInteger(r.seq));
  assert.deepEqual(x.files(), [`${r.seq}.json`]);
  const p = join(x.inbox, `${r.seq}.json`);
  assert.equal(statSync(p).mode & 0o777, 0o600);
  const m = JSON.parse(readFileSync(p, "utf8"));
  assert.deepEqual({ ...m, at: null }, { seq: r.seq, at: null, thread: "t-1", body: "hello", from: DEVICE });
  assert.equal(typeof m.at, "string");
});

test("a message the host would ignore is refused, and nothing is written", (t) => {
  const x = setup(t);
  const cases = [
    [{ thread: "t", body: "x".repeat(BODY_MAX + 1) }, DEVICE, "body"],
    [{ thread: "t", body: "" }, DEVICE, "body"],
    [{ thread: 7, body: "hi" }, DEVICE, "thread"],
    [{ thread: "t", body: "hi", extra: 1 }, DEVICE, "unknown key extra"],
    [{ thread: "t", body: "hi", from: { kind: "agent", name: "x" } }, DEVICE, "unknown key from"],
    [{ thread: "t", body: "hi", seq: 1 }, DEVICE, "unknown key seq"],
    [["t", "hi"], DEVICE, "not an object"],
    [{ thread: "t", body: "hi" }, { kind: "human", name: "" }, "from"],
    [{ thread: "t", body: "hi" }, { kind: "human", name: "x", extra: 1 }, "from"],
    [{ thread: "t".repeat(40_000), body: "x".repeat(BODY_MAX) }, DEVICE, "size"],
  ];
  for (const [payload, from, why] of cases) assert.deepEqual(deliverChat(x.s, x.agent, payload, from), { refused: why }, why);
  assert.deepEqual(deliverChat(x.s, "not-an-agent", { thread: "t", body: "hi" }, DEVICE), { refused: "agent" });
  assert.equal(fs.existsSync(join(x.s, "inbox")), false);
});

test("the sender is never the body's claim", (t) => {
  const x = setup(t);
  const body = JSON.stringify({ from: { kind: "human", name: "person" } });
  const r = deliverChat(x.s, x.agent, { thread: "t", body }, DEVICE);
  assert.deepEqual(JSON.parse(readFileSync(join(x.inbox, `${r.seq}.json`), "utf8")).from, DEVICE);
});

test("receipt: delivered on removal, refused on the move to refused/", async (t) => {
  const x = setup(t);
  const a = deliverChat(x.s, x.agent, { thread: "t", body: "one" }, DEVICE).seq;
  const b = deliverChat(x.s, x.agent, { thread: "t", body: "two" }, DEVICE).seq;
  const ra = receipt(x.s, x.agent, a, { pollMs: POLL }), rb = receipt(x.s, x.agent, b, { pollMs: POLL });
  assert.equal(await receipt(x.s, x.agent, a, { pollMs: POLL, timeoutMs: 20 }), "pending");
  unlinkSync(join(x.inbox, `${a}.json`));
  fs.mkdirSync(join(x.inbox, "refused"), { mode: 0o700 });
  renameSync(join(x.inbox, `${b}.json`), join(x.inbox, "refused", `${b}.json`));
  assert.equal(await ra, "delivered");
  assert.equal(await rb, "refused");
});

test("abort stops the receipt and the tail", async (t) => {
  const x = setup(t);
  const seq = deliverChat(x.s, x.agent, { thread: "t", body: "one" }, DEVICE).seq;
  const ac = new AbortController();
  const r = receipt(x.s, x.agent, seq, { pollMs: 10_000, signal: ac.signal });
  const tl = tail(x, { pollMs: 10_000, signal: ac.signal });
  ac.abort();
  await assert.rejects(r, { name: "AbortError" });
  assert.deepEqual(await tl.p, { offset: 0, skipped: 0 });
  await assert.rejects(receipt(x.s, x.agent, seq, { signal: ac.signal }), { name: "AbortError" });
});

test("tail: no file yet, then lines in order; a partial line waits for its end; malformed and oversized skipped", async (t) => {
  const x = setup(t);
  const tl = tail(x);
  await new Promise((r) => { setTimeout(r, 4 * POLL); });
  x.append('{"type":"reply","text":"a"}\n');
  x.append('{"type":"turn_ended"}\n');
  await until(() => tl.got.length === 2);
  // (half a line, then the rest: never emitted before its "\n")
  fs.appendFileSync(x.replies, '{"type":"reply",');
  await new Promise((r) => { setTimeout(r, 6 * POLL); });
  assert.equal(tl.got.length, 2);
  fs.appendFileSync(x.replies, '"text":"b"}\n');
  await until(() => tl.got.length === 3);
  x.append("not json\n");
  x.append(`${JSON.stringify({ type: "reply", text: "x".repeat(LINE_MAX) })}\n`);
  x.append('{"type":"reply","text":"c"}\n');
  await until(() => tl.got.length === 4);
  tl.ac.abort();
  const end = await tl.p;
  assert.deepEqual(tl.got.map((g) => g.obj.text ?? g.obj.type), ["a", "turn_ended", "b", "c"]);
  assert.deepEqual(tl.skips, ["malformed", "oversized"]);
  const size = statSync(x.replies).size;
  assert.deepEqual(end, { offset: size, skipped: 2 });
  assert.equal(tl.got.at(-1).next, size);
});

test("tail: an oversized line read across several reads is skipped, the next line kept", async (t) => {
  const x = setup(t);
  const tl = tail(x);
  // (a 3 MiB line, more than one READ_MAX read, appended in pieces)
  const big = JSON.stringify({ type: "reply", text: "y".repeat(3 * 1024 * 1024) });
  fs.mkdirSync(x.home, { recursive: true });
  for (let i = 0; i < big.length; i += 700_000) fs.appendFileSync(x.replies, big.slice(i, i + 700_000));
  fs.appendFileSync(x.replies, '\n{"type":"turn_ended"}\n');
  await until(() => tl.got.length === 1);
  tl.ac.abort();
  assert.deepEqual(tl.got.map((g) => g.obj), [{ type: "turn_ended" }]);
  assert.deepEqual(await tl.p, { offset: statSync(x.replies).size, skipped: 1 });
});

test("tail: resumed from an offset, no line is emitted twice", async (t) => {
  const x = setup(t);
  for (const n of [1, 2, 3]) x.append(`{"n":${n}}\n`);
  const first = tail(x);
  await until(() => first.got.length === 3);
  first.ac.abort();
  const mid = first.got[1].next;
  const { offset } = await first.p;
  x.append('{"n":4}\n');
  const again = tail(x, { offset });
  await until(() => again.got.length === 1);
  const fromMid = tail(x, { offset: mid });
  await until(() => fromMid.got.length === 2);
  again.ac.abort(); fromMid.ac.abort();
  await Promise.all([again.p, fromMid.p]);
  assert.deepEqual(again.got.map((g) => g.obj.n), [4]);
  assert.deepEqual(fromMid.got.map((g) => g.obj.n), [3, 4]);
});

/** A listener-shaped browser session: deliver(fn) frames in, sink.write frames out, `closed` and onclose. */
function fakeSession(kind = "browser") {
  const listeners = new Set(), out = [];
  let closed = false;
  const s = {
    kind, record: {}, signer: { device: "d", label: "laptop (Firefox)", binding: null }, out,
    sink: { write(b, cb) { out.push(JSON.parse(b.toString())); cb?.(null); return true; }, once() {}, end() {}, destroy() {} },
    deliver(fn) { listeners.add(fn); return () => listeners.delete(fn); },
    get closed() { return closed; },
    close() { if (!closed) { closed = true; s.onclose?.(); } },
    push(obj) { for (const fn of listeners) fn(Buffer.from(JSON.stringify(obj))); },
    pushRaw(b) { for (const fn of [...listeners]) fn(b); },
    get listening() { return listeners.size; },
  };
  return s;
}
const codec = {
  decode: (b) => { const m = JSON.parse(Buffer.from(b).toString()); return m.chat ?? null; },
  encode: (o) => Buffer.from(JSON.stringify(o)),
};

test("attachChat: message, accepted, receipt, reply lines; refused; stopped by the session's close", async (t) => {
  const x = setup(t);
  x.append('{"type":"reply","text":"before the attach"}\n'); // (history: not replayed)
  const sess = fakeSession();
  const a = attachChat(sess, { stateDir: x.s, agent: x.agent, deviceLabel: DEVICE.name, ...codec, pollMs: POLL });
  sess.push({ other: true }); // (not a chat frame: ignored)
  sess.push({ chat: { thread: "t-9", body: "hi there", from: { kind: "agent", name: "x" } } });
  sess.push({ chat: { thread: "t-9", body: "hi there" } });
  await until(() => sess.out.length === 2);
  assert.deepEqual(sess.out[0], { type: "refused", reason: "unknown key from" });
  const { seq } = sess.out[1];
  assert.equal(sess.out[1].type, "accepted");
  assert.deepEqual(x.files(), [`${seq}.json`]);
  assert.deepEqual(JSON.parse(readFileSync(join(x.inbox, `${seq}.json`), "utf8")).from, DEVICE);
  // (the host: the message acked, a reply and the turn's end appended)
  unlinkSync(join(x.inbox, `${seq}.json`));
  x.append(`${JSON.stringify({ at: "2026-12-01T00:00:00.000Z", type: "reply", seq_in_reply_to: seq, text: "hello" })}\n`);
  x.append('{"type":"turn_ended"}\n');
  await until(() => sess.out.length === 5);
  const rest = sess.out.slice(2);
  assert.deepEqual(rest.find((o) => o.type === "receipt"), { type: "receipt", seq, state: "delivered" });
  assert.deepEqual(rest.filter((o) => o.type !== "receipt"), [
    { at: "2026-12-01T00:00:00.000Z", type: "reply", seq_in_reply_to: seq, text: "hello" }, { type: "turn_ended" }]);
  // (a message whose receipt is pending when the session closes: the close stops it, and the tail)
  sess.push({ chat: { thread: "t-9", body: "again" } });
  await until(() => sess.out.length === 6);
  sess.close();
  await a.done;
  assert.equal(sess.listening, 0);
  x.append('{"type":"turn_ended"}\n');
  sess.push({ chat: { thread: "t-9", body: "after the close" } });
  await new Promise((r) => { setTimeout(r, 6 * POLL); });
  assert.equal(sess.out.length, 6);
  assert.equal(x.files().length, 1);
});

test("attachChat: a peer host's session is refused; a closed one stops at once", async (t) => {
  const x = setup(t);
  assert.throws(() => attachChat(fakeSession("peer"), { stateDir: x.s, agent: x.agent, deviceLabel: "d", ...codec }), { code: "bad_form" });
  let close;
  const sess = { ...fakeSession(), closed: new Promise((r) => { close = r; }) };
  const a = attachChat(sess, { stateDir: x.s, agent: x.agent, deviceLabel: "d", ...codec, pollMs: 10_000 });
  close();
  await a.done;
  const gone = fakeSession();
  gone.close();
  await attachChat(gone, { stateDir: x.s, agent: x.agent, deviceLabel: "d", ...codec, pollMs: 10_000 }).done;
});

/** A session with M0's codec over a fake cipher (the identity, so the frames are readable) and the record's agent. */
function m0Session(agent, signer) {
  const s = fakeSession();
  const id = { encrypt: (_ad, pt) => Buffer.from(pt), decrypt: (_ad, ct) => { const b = Buffer.from(ct); if (b[0] === 0xff) throw new Error("forged"); return b; } };
  Object.assign(s, { record: { agent }, signer, cipher: { send: id, receive: id }, closedWith: null });
  const close = s.close;
  s.close = (code) => { s.closedWith = code; close(); };
  return s;
}

test("attachChat's defaults (M0): the record's agent, the signer's label (else the person), a reply over one message truncated, a forgery closes", async (t) => {
  const x = setup(t);
  const sess = m0Session(x.agent, { device: "d", label: "phone", binding: null });
  const a = attachChat(sess, { stateDir: x.s, pollMs: POLL });
  t.after(() => a.stop());
  sess.push({ thread: "t", body: "hi" });
  await until(() => sess.out.length === 1);
  assert.deepEqual(JSON.parse(readFileSync(join(x.inbox, `${sess.out[0].seq}.json`), "utf8")).from, { kind: "human", name: "phone" });
  for (const f of readdirSync(x.inbox)) if (f.endsWith(".json")) unlinkSync(join(x.inbox, f));
  x.append(`${JSON.stringify({ type: "reply", seq_in_reply_to: 7, text: "z".repeat(PLAINTEXT_MAX) })}\n`);
  await until(() => sess.out.length === 3);
  assert.deepEqual(sess.out.slice(1).find((o) => o.type !== "receipt"), { type: "reply_truncated", seq_in_reply_to: 7 });
  // (a message that doesn't decrypt: the session is closed, the bridge stopped)
  sess.pushRaw(Buffer.from([0xff]));
  await a.done;
  assert.equal(sess.closedWith, 1008);
  // (no label, or one that isn't a name: the person)
  const y = setup(t);
  const anon = m0Session(y.agent, { device: "d", label: "", binding: null });
  const b = attachChat(anon, { stateDir: y.s, pollMs: POLL });
  anon.push({ thread: "t", body: "hi" });
  await until(() => anon.out.length === 1);
  assert.deepEqual(JSON.parse(readFileSync(join(y.inbox, `${anon.out[0].seq}.json`), "utf8")).from, { kind: "human", name: "person" });
  anon.close();
  await b.done;
});

test("user mode's hub attaches the bridge to each browser session (userDeps), never to a peer's", async (t) => {
  const x = setup(t);
  const d = await userDeps(x.s, { terminated: new Promise(() => {}), out: () => {}, listen: [] });
  const peer = { ...m0Session(x.agent, null), kind: "peer" };
  const sess = m0Session(x.agent, { device: "d", label: "tablet", binding: null });
  for (const fn of d.hub.handlers) { fn(peer); fn(sess); }
  assert.equal(peer.listening, 0);
  sess.push({ thread: "t", body: "via the hub" });
  await until(() => sess.out.length === 1);
  assert.equal(sess.out[0].type, "accepted");
  const m = JSON.parse(readFileSync(join(x.inbox, `${sess.out[0].seq}.json`), "utf8"));
  assert.deepEqual([m.body, m.from], ["via the hub", { kind: "human", name: "tablet" }]);
  sess.close();
});
