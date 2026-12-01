// A STUB of #233's lib/fleet/channel/streams.mjs, the server side (agents-ui/channel-streams at 24efab9e), until it is
// on this branch: the same shape, enough for the remote kernel and terminal handlers' rows.
//   handle(type, run, { accept }): accept(meta, type) decides every open BEFORE open_ok (true, or a promise of true,
//     accepts; a refuse reason "limit" | "forbidden" | "engine-off" | "no-engine-right" refuses with it; anything else, or a
//     throw, refuses "forbidden"); the stream gets no data until it's decided; then run(stream, meta);
//   an unknown type is refused "unknown-type", a 17th live stream "limit";
//   close(reason): the whole session, every stream at once; closed: Promise<{ reason, resumable: false }>;
//   a stream: send(bytes) -> Promise (bytes only; rejects once the stream is done), for-await over inbound messages,
//     close(reason, detail) with reason in CLOSE_REASONS (anything else throws, as #233's), closed.
// Test-only: open(type, meta) (the page's open, resolving once decided), stream.push(message), stream.pageClose(),
// stream.sendImpl (replace to make send reject or hang), stream.sent (what the host sent, as text).

export const CLOSE_REASONS = Object.freeze(["done", "error", "cancel", "superseded", "engine-off"]); // (the last two: the server's only)
export const REFUSE_REASONS = Object.freeze(["unknown-type", "limit", "forbidden", "engine-off", "no-engine-right"]);
export const STREAM_TYPES = Object.freeze(["chat", "fleet", "files", "kernel", "terminal"]);
const dec = new TextDecoder();

export class FakeStream {
  constructor(id, type, meta) {
    this.id = id;
    this.type = type;
    this.meta = meta;
    this.sent = [];
    this.refused = null;
    this.closedWith = null;
    this.inbox = [];
    this.waiters = [];
    this.done = false;
    this.closed = new Promise((r) => { this.resolveClosed = r; });
    this.sendImpl = (bytes) => { this.sent.push(dec.decode(bytes)); return Promise.resolve(); };
  }
  // ---- the host's side
  send(bytes) {
    if (!(bytes instanceof Uint8Array)) return Promise.reject(new TypeError("a stream sends bytes"));
    if (this.done) return Promise.reject(Object.assign(new Error("the stream has ended"), { code: "closed" }));
    return this.sendImpl(bytes);
  }
  close(reason = "done", detail) {
    if (this.done) return;
    if (!CLOSE_REASONS.includes(reason)) throw new Error("a close reason");
    this.end({ reason, ...(detail !== undefined ? { detail } : {}), by: "host" });
  }
  [Symbol.asyncIterator]() {
    return {
      next: () => {
        if (this.inbox.length) return Promise.resolve({ value: this.inbox.shift(), done: false });
        if (this.done) return Promise.resolve({ value: undefined, done: true });
        return new Promise((r) => this.waiters.push(r));
      },
      return: () => { this.close("cancel"); return Promise.resolve({ value: undefined, done: true }); },
    };
  }
  // ---- the page's side (tests)
  push(message) {
    if (this.done) return;
    const v = typeof message === "string" ? new TextEncoder().encode(message) : message;
    const w = this.waiters.shift();
    if (w) w({ value: v, done: false }); else this.inbox.push(v);
  }
  pageClose(reason = "done") { this.end({ reason, by: "page" }); }
  end(c) {
    if (this.done) return;
    this.done = true;
    this.closedWith = c;
    this.inbox = [];
    for (const w of this.waiters.splice(0)) w({ value: undefined, done: true });
    this.resolveClosed(c);
  }
}

const refusal = (x) => (typeof x === "string" && x !== "unknown-type" && REFUSE_REASONS.includes(x) ? x : "forbidden");

/** One session's server-side streams. */
export function fakeStreams({ maxStreams = 16 } = {}) {
  const handlers = new Map();
  const live = new Set();
  let lastId = 0, ended = null, resolveClosed;
  const s = {
    handlers,
    closed: new Promise((r) => { resolveClosed = r; }),
    handle(type, run, { accept = () => true } = {}) {
      if (!STREAM_TYPES.includes(type)) throw new Error("an unknown stream type");
      handlers.set(type, { run, accept });
    },
    close(reason = "closed") {
      if (ended) return;
      ended = { reason, resumable: false };
      for (const st of live) st.end({ reason, by: "session" });
      resolveClosed(ended);
    },
    /** The page opens a stream: resolves it once decided (refused: st.refused) and its handler has started. */
    async open(type, meta = {}) {
      const st = new FakeStream(++lastId, type, meta);
      if (ended) { st.refused = "closed"; st.end({ reason: ended.reason }); return st; }
      const h = handlers.get(type);
      if (!h) { st.refused = "unknown-type"; st.end({ reason: "refused" }); return st; }
      if ([...live].filter((x) => !x.done).length >= maxStreams) { st.refused = "limit"; st.end({ reason: "refused" }); return st; }
      let ok;
      try { ok = await h.accept(meta, type); } catch { ok = false; }
      if (ok !== true) { st.refused = refusal(ok); st.end({ reason: "refused" }); return st; }
      if (ended) { st.end({ reason: ended.reason }); return st; }
      live.add(st);
      st.handled = Promise.resolve().then(() => h.run(st, meta)).catch((e) => { st.error = e; if (!st.done) st.close("error"); });
      await new Promise((r) => { setImmediate(r); });
      return st;
    },
  };
  return s;
}
