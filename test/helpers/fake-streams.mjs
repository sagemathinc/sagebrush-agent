// A STUB of #8a's channel/streams.mjs server side (channel-8a-api-d1.md §3), until agents-ui's lands: enough for the
// remote kernel and terminal handlers' rows. Per session: handle(type, fn(stream, meta, who)), close(reason), closed.
// A stream: send(bytes) (a Promise), for-await over inbound messages (whole messages, as #8a reassembles them),
// close(reason, detail), closed; and, stub-only, refuse(reason) (how a handler refuses an open: the API note doesn't
// say yet) and the test's side: open(type, meta, who), push(message) (the page sends), pageClose() (the page closes).

const dec = new TextDecoder();

export class FakeStream {
  constructor(type, meta) {
    this.type = type;
    this.meta = meta;
    this.sent = []; // (what the host sent, as text)
    this.refused = null;
    this.closedWith = null;
    this.inbox = [];
    this.waiters = [];
    this.ended = false;
    this.closed = new Promise((r) => { this.resolveClosed = r; });
  }
  // ---- the host's side
  send(bytes) {
    if (this.closedWith || this.refused) return Promise.reject(new Error("closed"));
    this.sent.push(typeof bytes === "string" ? bytes : dec.decode(bytes));
    return Promise.resolve();
  }
  refuse(reason) { this.refused = reason; this.end({ reason: "refused", detail: reason }); }
  close(reason = "done", detail) { this.end({ reason, ...(detail !== undefined ? { detail } : {}), by: "host" }); }
  [Symbol.asyncIterator]() {
    return {
      next: () => {
        if (this.inbox.length) return Promise.resolve({ value: this.inbox.shift(), done: false });
        if (this.ended) return Promise.resolve({ value: undefined, done: true });
        return new Promise((r) => this.waiters.push(r));
      },
      return: () => Promise.resolve({ value: undefined, done: true }),
    };
  }
  // ---- the page's side (tests)
  push(message) {
    if (this.ended) return;
    const v = typeof message === "string" ? new TextEncoder().encode(message) : message;
    const w = this.waiters.shift();
    if (w) w({ value: v, done: false }); else this.inbox.push(v);
  }
  pageClose(reason = "done") { this.end({ reason, by: "page" }); }
  end(c) {
    if (this.closedWith) return;
    this.closedWith = c;
    this.ended = true;
    for (const w of this.waiters.splice(0)) w({ value: undefined, done: true });
    this.resolveClosed(c);
  }
}

/** One session's server-side streams. */
export function fakeStreams({ maxStreams = 16 } = {}) {
  const handlers = new Map();
  const open = new Set();
  let resolveClosed;
  const s = {
    handlers,
    closed: new Promise((r) => { resolveClosed = r; }),
    handle(type, fn) { handlers.set(type, fn); },
    close(reason = "done") {
      for (const st of open) st.end({ reason: "transport-lost", by: "session" });
      resolveClosed({ reason, resumable: false });
    },
    /** The page opens a stream; resolves it once the handler has run to its first await (so a refusal is visible). */
    async open(type, meta, who) {
      const st = new FakeStream(type, meta);
      if (!handlers.has(type)) { st.refuse("unknown-type"); return st; }
      if ([...open].filter((x) => !x.ended).length >= maxStreams) { st.refuse("limit"); return st; }
      open.add(st);
      st.done = Promise.resolve().then(() => handlers.get(type)(st, meta, who)).catch((e) => { st.error = e; });
      await new Promise((r) => { setImmediate(r); });
      return st;
    },
  };
  return s;
}
