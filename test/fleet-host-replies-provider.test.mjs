// The host's "replies" stream (lib/fleet/host/replies-provider.mjs; the contract on sagemathinc/sagebrush#3787): one
// agent's replies.jsonl, read only, for the person. A stand-in stream; the poll's sleep driven by the test.
import assert from "node:assert/strict";
import fs from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { decideOpen, MATRIX, PERSON_TYPES } from "../lib/fleet/host/dispatch.mjs";
import { STREAM_TYPES } from "../lib/fleet/channel/frames.mjs";
import { CAPS } from "../lib/fleet/channel/streams.mjs";
import { LINE_MAX, MESSAGE_MAX, metaOk, PER_SESSION, repliesProvider, TAIL_BYTES, tailStart } from "../lib/fleet/host/replies-provider.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const A = "a".repeat(26);
const B = `${"b".repeat(25)}a`; // (another agent id, in the id form)

/** A stand-in stream: what's sent (decoded), how it closed, and page input to push. */
function fakeStream({ cap = CAPS.replies } = {}) {
  const sent = [], inbox = [];
  let wake = null, resolveClosed;
  const s = {
    sent, closedWith: null,
    closed: new Promise((r) => { resolveClosed = r; }),
    // (as streams.mjs: a message over the type's cap is refused)
    async send(bytes) { if (s.closedWith) throw new Error("closed"); if (bytes.length > cap) throw new Error("a replies message over its cap"); sent.push(JSON.parse(new TextDecoder().decode(bytes))); },
    close(reason, detail) { if (s.closedWith) return; s.closedWith = [reason, detail]; resolveClosed(); wake?.(); },
    push(bytes) { inbox.push(bytes); wake?.(); },
    async *[Symbol.asyncIterator]() {
      for (;;) {
        if (inbox.length) { yield inbox.shift(); continue; }
        if (s.closedWith) return;
        await new Promise((r) => { wake = r; });
      }
    },
  };
  return s;
}

/** A provider over a fresh state dir; ticks() lets one poll pass. */
function setup({ agents = [A], fsx, messageMax } = {}) {
  const s = tmpDir("sb-replies-");
  const known = new Set(agents);
  let release = [];
  const sleep = () => new Promise((r) => { release.push(r); });
  const p = repliesProvider({ stateDir: s, agentExists: (a) => known.has(a), sleep, ...(fsx ? { fsx } : {}), ...(messageMax ? { messageMax } : {}) });
  const file = (a = A) => { fs.mkdirSync(join(s, "agents", a), { recursive: true }); return join(s, "agents", a, "replies.jsonl"); };
  const tick = async () => { await new Promise((r) => setImmediate(r)); const rs = release; release = []; rs.forEach((r) => r()); await new Promise((r) => setImmediate(r)); await new Promise((r) => setImmediate(r)); };
  return { s, p, file, known, tick };
}
const line = (o) => `${JSON.stringify(o)}\n`;

test("meta: { agent } or { agent, from } only; an unknown agent is refused; a fifth stream in a session is refused \"limit\"", async () => {
  assert.ok(metaOk({ agent: A }) && metaOk({ agent: A, from: 0 }) && metaOk({ agent: A, from: 120 }));
  for (const m of [null, [], {}, { agent: "" }, { agent: 1 }, { agent: A, from: -1 }, { agent: A, from: 1.5 }, { agent: A, from: "0" }, { agent: A, extra: 1 }]) assert.equal(metaOk(m), false, JSON.stringify(m));
  const h = setup();
  const sess = {};
  const one = h.p(sess);
  assert.equal(one.accept({ agent: A }), true);
  assert.equal(one.accept({ agent: B }), "forbidden");
  assert.equal(one.accept({ agent: A, nope: 1 }), "forbidden");
  const streams = [];
  for (let i = 0; i < PER_SESSION; i++) { const st = fakeStream(); streams.push(st); one.run(st, { agent: A }); }
  await h.tick();
  assert.equal(one.accept({ agent: A }), "limit");
  for (const st of streams) st.close("cancel");
  await h.tick();
  assert.equal(one.accept({ agent: A }), true, "freed when they close");
});

test("each line as a record with the cursor past it, then caught_up; a partial line waits for its newline; a resume from a cursor", async () => {
  const h = setup();
  const f = h.file();
  const r1 = line({ type: "cli_bin", cli: "claude" }), r2 = line({ type: "reply", text: "hi" });
  fs.writeFileSync(f, r1 + r2 + '{"type":"rep');
  const st = fakeStream();
  h.p({}).run(st, { agent: A });
  await h.tick();
  const n1 = Buffer.byteLength(r1), n2 = n1 + Buffer.byteLength(r2);
  assert.deepEqual(st.sent, [{ t: "rec", next: n1, rec: { type: "cli_bin", cli: "claude" } }, { t: "rec", next: n2, rec: { type: "reply", text: "hi" } }, { t: "caught_up", next: n2 }]);
  fs.appendFileSync(f, 'ly"}\n');
  await h.tick();
  assert.deepEqual(st.sent.at(-1), { t: "rec", next: fs.statSync(f).size, rec: { type: "reply" } });
  st.close("cancel");
  // (from a cursor: only what comes after it)
  const st2 = fakeStream();
  h.p({}).run(st2, { agent: A, from: n1 });
  await h.tick();
  assert.deepEqual(st2.sent.map((m) => m.t), ["rec", "rec", "caught_up"]);
  assert.equal(st2.sent[0].next, n2);
  st2.close("cancel");
});

test("no cursor on a long file: the last TAIL_BYTES from their first whole line; no file yet: caught up at 0, then lines as they come", async () => {
  const h = setup();
  const f = h.file();
  const filler = line({ type: "reply", text: "x".repeat(1000) });
  let body = "";
  while (Buffer.byteLength(body) < TAIL_BYTES * 2) body += filler;
  fs.writeFileSync(f, body);
  const st = fakeStream();
  h.p({}).run(st, { agent: A });
  await h.tick();
  const recs = st.sent.filter((m) => m.t === "rec");
  assert.ok(recs.length > 0 && recs.length <= Math.ceil(TAIL_BYTES / Buffer.byteLength(filler)), `${recs.length} records`);
  assert.equal(st.sent.at(-1).t, "caught_up");
  assert.equal(st.sent.at(-1).next, Buffer.byteLength(body));
  st.close("cancel");
  h.known.add(B);
  const st2 = fakeStream();
  h.p({}).run(st2, { agent: B });
  await h.tick();
  assert.deepEqual(st2.sent, [{ t: "caught_up", next: 0 }]);
  fs.appendFileSync(h.file(B), line({ type: "installing", got: 1, size: 2 }));
  await h.tick();
  assert.equal(st2.sent.at(-1).t, "rec");
  st2.close("cancel");
});

test("a line over LINE_MAX, and one that isn't a JSON object, are skipped with their size; a truncated file resets to 0", async () => {
  const h = setup();
  const f = h.file();
  const big = `${JSON.stringify({ type: "reply", text: "y".repeat(LINE_MAX) })}\n`;
  fs.writeFileSync(f, big + "not json\n" + "[1,2]\n" + line({ type: "turn_ended" }));
  const st = fakeStream();
  h.p({}).run(st, { agent: A });
  await h.tick();
  assert.deepEqual(st.sent.map((m) => m.t), ["skipped", "skipped", "skipped", "rec", "caught_up"]);
  assert.equal(st.sent[0].bytes, Buffer.byteLength(big) - 1);
  fs.writeFileSync(f, line({ type: "reply", text: "new" }));
  await h.tick();
  assert.deepEqual(st.sent.slice(-2).map((m) => m.t), ["reset", "rec"]);
  assert.equal(st.sent.at(-2).reason, "truncated");
  st.close("cancel");
});

test("closes: data from the page is error \"protocol\"; the agent leaving the host is error \"gone\"; a file that can't be read is error \"io\"", async () => {
  const h = setup();
  h.file();
  const st = fakeStream();
  const done = h.p({}).run(st, { agent: A });
  await h.tick();
  st.push(new Uint8Array([1]));
  await h.tick();
  assert.deepEqual(st.closedWith, ["error", "protocol"]);
  await h.tick();
  await done;
  const st2 = fakeStream();
  const done2 = h.p({}).run(st2, { agent: A });
  await h.tick();
  h.known.delete(A);
  await h.tick();
  assert.deepEqual(st2.closedWith, ["error", "gone"]);
  await done2;
  const bad = { ...fs, statSync: () => { throw Object.assign(new Error("EACCES"), { code: "EACCES" }); } };
  const h3 = setup({ fsx: bad });
  const st3 = fakeStream();
  await h3.p({}).run(st3, { agent: A });
  assert.deepEqual(st3.closedWith, ["error", "io"]);
});

test("dispatch: replies is host scope only, with a live owner device; it names an agent the host knows; host_engine isn't needed; not while restoring", () => {
  assert.ok(STREAM_TYPES.includes("replies"));
  assert.equal(CAPS.replies, MESSAGE_MAX, "the cap binds both ways: a record's message must fit");
  assert.deepEqual(MATRIX.replies, ["host"]);
  assert.ok(PERSON_TYPES.includes("replies"));
  const record = { mode: "streams", streams: true };
  const host = { mode: "streams", scope: "host", record };
  const ctx = { ownerLive: () => true, hostEngine: () => false, agentExists: (a) => a === A, restoring: () => false };
  assert.deepEqual(decideOpen("replies", host, ctx, { agent: A }), { ok: true, agent: A });
  assert.equal(decideOpen("replies", host, { ...ctx, ownerLive: () => false }, { agent: A }).reason, "not-owner");
  assert.equal(decideOpen("replies", host, ctx, {}).reason, "no-agent");
  assert.equal(decideOpen("replies", host, { ...ctx, restoring: () => true }, { agent: A }).reason, "restoring");
  assert.equal(decideOpen("replies", { ...host, scope: "agent", agent: A }, ctx, { agent: A }).reason, "scope");
});

test("one line longer than a whole read (over 1 MiB) is skipped to its end, and the next record follows", async () => {
  const h = setup();
  const f = h.file();
  const huge = `${"z".repeat(1536 * 1024)}\n`;
  fs.writeFileSync(f, huge + line({ type: "turn_ended" }));
  const st = fakeStream();
  h.p({}).run(st, { agent: A, from: 0 });
  await h.tick();
  await h.tick();
  assert.deepEqual(st.sent.map((m) => m.t), ["skipped", "rec", "caught_up"]);
  assert.equal(st.sent[0].next, Buffer.byteLength(huge));
  assert.equal(st.sent[0].bytes, Buffer.byteLength(huge) - 1);
  st.close("cancel");
});

test("no cursor, a tail window that opens inside a long line: it starts at that line's end, not at the file's", async () => {
  const h = setup();
  const f = h.file();
  const long = `${"q".repeat(TAIL_BYTES + 1000)}\n`;
  fs.writeFileSync(f, line({ type: "old" }).repeat(5000) + long + line({ type: "turn_ended" }));
  const st = fakeStream();
  h.p({}).run(st, { agent: A });
  await h.tick();
  assert.deepEqual(st.sent.map((m) => m.t), ["rec", "caught_up"]);
  assert.equal(st.sent[0].rec.type, "turn_ended");
  st.close("cancel");
});

test("review round 1: a record near LINE_MAX arrives under the stream's real cap; one whose message would pass the cap is skipped; a refused send closes \"io\", never silence", async () => {
  assert.equal(CAPS.replies, MESSAGE_MAX);
  assert.ok(MESSAGE_MAX >= LINE_MAX + 1024, "a whole line fits with its envelope");
  const h = setup();
  const f = h.file();
  const near = line({ type: "reply", text: "n".repeat(LINE_MAX - 100) });
  fs.writeFileSync(f, line({ type: "a" }) + near + line({ type: "b" }));
  const st = fakeStream();
  h.p({}).run(st, { agent: A });
  await h.tick();
  assert.deepEqual(st.sent.map((m) => m.t), ["rec", "rec", "rec", "caught_up"]);
  assert.equal(st.sent[1].rec.text.length, LINE_MAX - 100, "the near-LINE_MAX record arrives whole");
  assert.equal(st.sent[2].rec.type, "b", "and what follows it");
  st.close("cancel");
  // (a stream that refuses even small messages: closed error io at once, not left open and silent)
  const tiny = fakeStream({ cap: 8 });
  await h.p({}).run(tiny, { agent: A });
  assert.deepEqual(tiny.closedWith, ["error", "io"]);
});

test("a record whose message wouldn't fit the cap is sent as skipped (the guard, with a small cap)", async () => {
  const h = setup({ messageMax: 200 });
  fs.writeFileSync(h.file(), line({ type: "a" }) + line({ type: "reply", text: "w".repeat(300) }) + line({ type: "b" }));
  const st = fakeStream();
  h.p({}).run(st, { agent: A });
  await h.tick();
  assert.deepEqual(st.sent.map((m) => m.t), ["rec", "skipped", "rec", "caught_up"]);
  st.close("cancel");
});

test("security review N1: a long line with no newline yet is never read again from its start; it's skipped once its newline comes", async () => {
  let read = 0;
  const counting = { ...fs, readSync: (fd, buf, off, len, at) => { const n = fs.readSync(fd, buf, off, len, at); read += n; return n; } };
  const h = setup({ fsx: counting });
  const f = h.file();
  fs.writeFileSync(f, line({ type: "a" }) + "x".repeat(LINE_MAX + 10_000));
  const st = fakeStream();
  h.p({}).run(st, { agent: A, from: 0 });
  await h.tick();
  const afterFirst = read;
  for (let i = 0; i < 5; i++) { fs.appendFileSync(f, "x".repeat(1000)); await h.tick(); }
  // (the new bytes, and a few 64-byte reads a poll for the replaced-file checks (before the cursor and before the
  //  scan's end, each pass): never the line again from its start, 70 KB)
  assert.ok(read - afterFirst <= 5 * 1000 + 6 * 4 * 64, `only the new bytes read: ${read - afterFirst}`);
  fs.appendFileSync(f, "\n" + line({ type: "b" }));
  await h.tick();
  await h.tick();
  assert.deepEqual(st.sent.filter((m) => m.t !== "caught_up").map((m) => m.t), ["rec", "skipped", "rec"]);
  assert.equal(st.sent.find((m) => m.t === "skipped").bytes, LINE_MAX + 10_000 + 5000);
  st.close("cancel");
});

test("security review N2: the agent must be an agent id in form, before the host's own check", () => {
  assert.equal(metaOk({ agent: "not-an-id" }), false);
  assert.equal(metaOk({ agent: "a".repeat(27) }), false);
  assert.equal(metaOk({ agent: B }), true);
});

test("automated review at cc8a532 (3): a tail window starting exactly at a line keeps that line; one inside a long unfinished line skips it to its end, never inventing a record from its tail", async () => {
  const h = setup();
  const f = h.file();
  const first = line({ n: 1 });
  // (the window, the last TAIL_BYTES, starts exactly at the line `first`)
  const pad = line({ type: "pad", text: "p".repeat(500) }).repeat(1000);
  fs.writeFileSync(f, pad + first + "z".repeat(TAIL_BYTES - Buffer.byteLength(first)));
  // (make the file end exactly TAIL_BYTES after `first` starts, the last line still unfinished)
  const size = fs.statSync(f).size;
  assert.equal(size - (Buffer.byteLength(pad)), TAIL_BYTES);
  const st = fakeStream();
  h.p({}).run(st, { agent: A });
  await h.tick();
  assert.deepEqual(st.sent[0], { t: "rec", next: Buffer.byteLength(pad) + Buffer.byteLength(first), rec: { n: 1 } });
  st.close("cancel");
  // (a window inside one long line with no newline: the "{}" that ends it later is that line's end, not a record)
  const h2 = setup();
  const f2 = h2.file();
  fs.writeFileSync(f2, "x".repeat(TAIL_BYTES + 1));
  const st2 = fakeStream();
  h2.p({}).run(st2, { agent: A });
  await h2.tick();
  fs.appendFileSync(f2, "{}\n" + line({ type: "after" }));
  await h2.tick();
  await h2.tick();
  assert.deepEqual(st2.sent.filter((m) => m.t !== "caught_up").map((m) => m.t === "rec" ? m.rec.type ?? "{}" : m.t), ["skipped", "after"]);
  st2.close("cancel");
});

test("automated review at cc8a532 (4): five opens at the same moment: the fifth is refused \"limit\" at accept, never accepted then closed", () => {
  const h = setup();
  const sess = {}, one = h.p(sess);
  for (let i = 0; i < PER_SESSION; i++) assert.equal(one.accept({ agent: A }), true, `open ${i + 1}`);
  assert.equal(one.accept({ agent: A }), "limit");
});

test("automated review at cc8a532 (7, 8): a line that isn't strict UTF-8, or a JSON object too deep to encode again, is skipped and the stream goes on", async () => {
  const h = setup();
  const f = h.file();
  const bad = Buffer.concat([Buffer.from('{"x":"a'), Buffer.from([0xff]), Buffer.from('b"}\n')]);
  const deep = `{"d":${"[".repeat(5000)}${"]".repeat(5000)}}\n`;
  fs.writeFileSync(f, Buffer.concat([bad, Buffer.from(deep), Buffer.from(line({ type: "ok" }))]));
  const st = fakeStream();
  h.p({}).run(st, { agent: A });
  await h.tick();
  assert.equal(st.sent[0].t, "skipped");
  assert.equal(st.sent[0].bytes, bad.length - 1);
  assert.ok(["skipped", "rec"].includes(st.sent[1].t), "the deep one: sent if it encodes, else skipped, never a crash");
  assert.equal(st.sent.find((m) => m.t === "rec" && m.rec.type === "ok")?.rec.type, "ok");
  assert.equal(st.closedWith, null);
  st.close("cancel");
});

test("automated review at cc8a532 (9): the agent leaving while a send waits for credit closes \"gone\" without the page reading on; a file put in place of another starts over (reset)", async () => {
  const h = setup();
  h.file();
  fs.writeFileSync(h.file(), line({ type: "a" }));
  let hold;
  const st = fakeStream();
  const send = st.send.bind(st);
  st.send = (b) => (hold ? new Promise(() => {}) : send(b));
  hold = true;
  h.p({}).run(st, { agent: A });
  await h.tick();
  h.known.delete(A);
  await h.tick();
  assert.deepEqual(st.closedWith, ["error", "gone"]);
  // (replaced by a new file, larger than the cursor: reset, then its records)
  const h2 = setup();
  const f = h2.file();
  fs.writeFileSync(f, line({ type: "old" }));
  const st2 = fakeStream();
  h2.p({}).run(st2, { agent: A });
  await h2.tick();
  fs.rmSync(f);
  fs.writeFileSync(f, line({ type: "new1" }) + line({ type: "new2" }));
  await h2.tick();
  assert.deepEqual(st2.sent.slice(-3).map((m) => m.t === "rec" ? m.rec.type : m.t), ["reset", "new1", "new2"]);
  st2.close("cancel");
});

test("a file put in place of another under the same inode number (as Linux may give a deleted file's number to the next) still resets: the bytes before the cursor show it", async () => {
  const h = setup();
  const f = h.file();
  fs.writeFileSync(f, line({ type: "old", text: "o".repeat(40) }));
  // (an inode that never changes: the content check alone must see the replacement)
  const sameIno = { ...fs, statSync: (p) => { const st = fs.statSync(p); return { size: st.size, ino: 7 }; } };
  const h2 = setup({ fsx: sameIno });
  const f2 = h2.file();
  fs.writeFileSync(f2, line({ type: "old", text: "o".repeat(40) }));
  const st = fakeStream();
  h2.p({}).run(st, { agent: A });
  await h2.tick();
  fs.writeFileSync(f2, line({ type: "new1", text: "n".repeat(40) }) + line({ type: "new2" }));
  await h2.tick();
  assert.deepEqual(st.sent.slice(-3).map((m) => m.t === "rec" ? m.rec.type : m.t), ["reset", "new1", "new2"]);
  // (appended to, not replaced: no reset)
  fs.appendFileSync(f2, line({ type: "more" }));
  await h2.tick();
  assert.deepEqual(st.sent.slice(-1).map((m) => m.rec?.type), ["more"]);
  assert.equal(st.sent.filter((m) => m.t === "reset").length, 1);
  st.close("cancel");
  void f;
});

test("automated final round at c9e438b: a recreated log (same inode) resets and replays its first record; a long unfinished line truncated back to the cursor doesn't hide what follows; a tail inside a long line counts the whole line", async () => {
  const sameIno = { ...fs, statSync: (p) => { const st = fs.statSync(p); return { size: st.size, ino: 7 }; } };
  // (1) 15 bytes, then two 16-byte records in a new file under the same inode
  const h = setup({ fsx: sameIno });
  const f = h.file();
  fs.writeFileSync(f, '{"n":"abcdef"}\n'); // one 15-byte record
  const st = fakeStream();
  h.p({}).run(st, { agent: A });
  await h.tick();
  fs.writeFileSync(f, '{"n":"0123456"}\n{"n":"6543210"}\n');
  await h.tick();
  assert.deepEqual(st.sent.slice(-3).map((m) => m.t === "rec" ? `${m.rec.n}@${m.next}` : m.t), ["reset", "0123456@16", "6543210@32"]);
  st.close("cancel");
  // (2) a record, then an unfinished line past LINE_MAX; truncated back to the cursor; then a record
  const h2 = setup();
  const f2 = h2.file();
  fs.writeFileSync(f2, '{"n":1}\n' + "x".repeat(70_001));
  const st2 = fakeStream();
  h2.p({}).run(st2, { agent: A });
  await h2.tick();
  fs.truncateSync(f2, 8);
  fs.appendFileSync(f2, '{"n":2}\n');
  await h2.tick();
  await h2.tick();
  assert.deepEqual(st2.sent.filter((m) => m.t === "rec").map((m) => `${m.rec.n}@${m.next}`), ["1@8", "2@16"]);
  st2.close("cancel");
  // (3) the tail opens inside a long line; completed, it's skipped with its whole length, counted from its real start
  const h3 = setup();
  const f3 = h3.file();
  const head = '{"n":0}\n';
  const longLen = 300_000; // (written short by 1000, still longer than the window: the tail opens inside it)
  // (the line written short of its end, longer than the window: the tail opens inside it)
  fs.writeFileSync(f3, head + "y".repeat(longLen - 1000));
  const st3 = fakeStream();
  h3.p({}).run(st3, { agent: A });
  await h3.tick();
  const have = fs.statSync(f3).size - head.length;
  fs.appendFileSync(f3, "y".repeat(longLen - have) + "\n");
  await h3.tick();
  await h3.tick();
  const sk = st3.sent.find((m) => m.t === "skipped");
  assert.deepEqual(sk, { t: "skipped", next: head.length + longLen + 1, bytes: longLen });
  st3.close("cancel");
});

test("automated final round at 1f05c81: a long unfinished line truncated and the file regrown past it before the next poll resets and replays; a rewrite while caught_up waits for credit resets", async () => {
  // (1) a record, an unfinished line past LINE_MAX; cut back to the cursor and two records written to the same size
  const h = setup();
  const f = h.file();
  fs.writeFileSync(f, '{"n":1}\n' + "x".repeat(70_001));
  const st = fakeStream();
  h.p({}).run(st, { agent: A });
  await h.tick();
  const rec = (n, len) => { const s = `{"n":${n},"p":""}\n`; return `{"n":${n},"p":"${"p".repeat(len - s.length)}"}\n`; };
  fs.truncateSync(f, 8);
  fs.appendFileSync(f, rec(2, 35_000) + rec(3, 70_009 - 8 - 35_000));
  assert.equal(fs.statSync(f).size, 70_009);
  await h.tick();
  await h.tick();
  fs.appendFileSync(f, '{"n":4}\n');
  await h.tick();
  await h.tick();
  const got = st.sent.map((m) => m.t === "rec" ? `${m.rec.n}@${m.next}` : m.t);
  assert.deepEqual(got.slice(got.indexOf("reset")).filter((x) => x !== "caught_up"), ["reset", "1@8", "2@35008", "3@70009", "4@70017"]);
  assert.equal(st.sent.filter((m) => m.t === "skipped").length, 0);
  st.close("cancel");
  // (2) five records sent; the file rewritten in place while caught_up waits: the fifth replaced, one more after it
  const h2 = setup();
  const f2 = h2.file();
  const five = [1, 2, 3, 4, 5].map((n) => `{"n":${n}}\n`).join("");
  fs.writeFileSync(f2, five);
  const st2 = fakeStream();
  const send = st2.send.bind(st2);
  let release = null;
  st2.send = (b) => {
    if (release === null && JSON.parse(new TextDecoder().decode(b)).t === "caught_up") return new Promise((r) => { release = () => r(send(b)); });
    return send(b);
  };
  h2.p({}).run(st2, { agent: A });
  await h2.tick();
  assert.equal(typeof release, "function");
  fs.writeFileSync(f2, five.slice(0, 32) + '{"n":50}\n{"n":60}\n');
  release();
  await h2.tick();
  await h2.tick();
  const got2 = st2.sent.map((m) => m.t === "rec" ? `${m.rec.n}@${m.next}` : m.t);
  assert.deepEqual(got2.slice(got2.indexOf("reset")), ["reset", "1@8", "2@16", "3@24", "4@32", "50@41", "60@50"]);
  assert.equal(st2.sent.filter((m) => m.t === "skipped").length, 0);
  st2.close("cancel");
});

test("automated final round at 11bf674: a resume from a cursor whose first caught_up waits for credit while the file is rewritten resets and replays", async () => {
  const h = setup();
  const f = h.file();
  fs.writeFileSync(f, '{"n":1}\n{"n":2}\n');
  const st = fakeStream();
  const send = st.send.bind(st);
  let release = null;
  st.send = (b) => {
    if (release === null && JSON.parse(new TextDecoder().decode(b)).t === "caught_up") return new Promise((r) => { release = () => r(send(b)); });
    return send(b);
  };
  h.p({}).run(st, { agent: A, from: 16 });
  await h.tick();
  assert.equal(typeof release, "function");
  fs.writeFileSync(f, '{"n":10}\n{"n":20}\n{"n":30}\n');
  release();
  await h.tick();
  await h.tick();
  assert.deepEqual(st.sent.map((m) => m.t === "rec" ? `${m.rec.n}@${m.next}` : m.t === "caught_up" ? `caught_up@${m.next}` : m.t), ["caught_up@16", "reset", "10@9", "20@18", "30@27"]);
  st.close("cancel");
});

test("security review N3: the look back for a long line's start yields between reads (the host stays responsive) and stops when the stream is gone", async () => {
  const h = setup();
  const f = h.file();
  // (a record, then one unfinished line of 3.5 MiB: the look back from the tail window takes several reads)
  fs.writeFileSync(f, '{"n":1}\n' + "x".repeat(3.5 * 1024 * 1024));
  const size = fs.statSync(f).size;
  let pauses = 0;
  const r = await tailStart(f, size, { pause: async () => { pauses++; } });
  assert.deepEqual(r, { pos: 8, skipping: size });
  assert.ok(pauses >= 3, `a pause before each read back: ${pauses}`);
  // (a timer due meanwhile runs during the look, not after it)
  let ticked = false;
  setTimeout(() => { ticked = true; }, 0);
  let sawTick = false;
  await tailStart(f, size, { pause: () => new Promise((res) => { setTimeout(() => { sawTick ||= ticked; res(); }, 1); }) });
  assert.ok(sawTick, "the event loop ran during the look back");
  // (stopped: the look ends at once)
  let reads = 0;
  const counting = { ...fs, readSync: (...a) => { reads++; return fs.readSync(...a); } };
  await tailStart(f, size, { fsx: counting, pause: async () => {}, stopped: () => true });
  assert.equal(reads, 1, "only the window was read");
});

test("tests review on #346: the look back's own default pause yields to the event loop before it ends; the provider stops it once the stream is closed", async () => {
  const h = setup();
  const f = h.file();
  fs.writeFileSync(f, '{"n":1}\n' + "x".repeat(3.5 * 1024 * 1024));
  const size = fs.statSync(f).size;
  // (no pause given: the default one must yield to the event loop, not just to the microtask queue. A callback queued
  //  with setImmediate before the look back starts runs at its first yield; a setTimeout(0) may not be due yet when a
  //  fast scan ends, so it isn't the check (Codex review on #386))
  let yielded = false;
  setImmediate(() => { yielded = true; });
  const r = await tailStart(f, size);
  assert.deepEqual(r, { pos: 8, skipping: size });
  assert.ok(yielded, "an immediate queued before the look back ran before it ended");
  // (the provider: a stream closed right after it opens reads the tail window and stops; the look back's 1 MiB reads
  //  back over the long line never happen)
  let big = 0;
  const counting = { ...fs, readSync: (fd, buf, off, len, at) => { if (len >= 1024 * 1024 && len !== 256 * 1024 + 1) big++; return fs.readSync(fd, buf, off, len, at); } };
  const h2 = setup({ fsx: counting });
  const f2 = h2.file();
  fs.writeFileSync(f2, '{"n":1}\n' + "x".repeat(3.5 * 1024 * 1024));
  const st = fakeStream();
  const done = h2.p({}).run(st, { agent: A });
  st.close("cancel");
  await done;
  assert.equal(big, 0, "no read back after the stream closed");
});
