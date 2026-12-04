// The host's "replies" stream (lib/fleet/host/replies-provider.mjs; the contract on sagemathinc/sagebrush#3787): one
// agent's replies.jsonl, read only, for the person. A stand-in stream; the poll's sleep driven by the test.
import assert from "node:assert/strict";
import fs from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { decideOpen, MATRIX, PERSON_TYPES } from "../lib/fleet/host/dispatch.mjs";
import { STREAM_TYPES } from "../lib/fleet/channel/frames.mjs";
import { CAPS } from "../lib/fleet/channel/streams.mjs";
import { LINE_MAX, MESSAGE_MAX, metaOk, PER_SESSION, repliesProvider, TAIL_BYTES } from "../lib/fleet/host/replies-provider.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const A = "a".repeat(26);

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
  assert.equal(one.accept({ agent: "b".repeat(26) }), "forbidden");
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
  const B = "b".repeat(26);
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
