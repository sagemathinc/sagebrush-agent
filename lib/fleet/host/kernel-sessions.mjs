// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404) until its SEC lane: the host's shared kernel sessions
// (sagebrush design/shared-kernel-session.md §1-4): one `sagebrush --gateway-fd 3 --pages` child per named session,
// its attachments multiplexed on fd 3, and in-memory shares that let one agent attach.
//
//   - A session is named by its key (the full sha256 of the notebook's canonical path, 52 base32 characters). The
//     first person attachment creates it with its lang (default sage); a later one with another lang is refused, in
//     words. At most MAX_SESSIONS sessions on the host and MAX_ATTACH attachments per session.
//   - Actors are this table's, never the page's: "person" for the person's host-scope kernel streams, "agent:<id>" for
//     the agent tool's attachment. The child learns each in {p, open: {actor}}.
//   - fd 3 lines: {p, open: {actor}}, {p, m: <message>}, {p, close: {reason}} to the child; {p, m}, {p, close: {code,
//     reason}} and, last, {close, reason} from it. A page's message is parsed and re-serialized here, and the line it
//     makes is measured: one over LINE_MAX closes only that page, so no page can send the child a line it can't read
//     (which would close the whole session). A page's next message is taken only once fd 3 has room (as #252's rule:
//     a child that doesn't read holds its pages, never the host's memory). Each attachment's messages wait for its
//     stream's credit in a queue of at most QUEUE_BYTES (UTF-8 bytes); a page that doesn't read is closed (1013), not
//     the rest.
//   - Ends as #252's: the child's close of one page, its last {close, reason}, or its exit with no close line ends the
//     page (or every page) only after the page's queue is delivered, then, unless the code is 1000, one last message
//     {"exit":{"code","reason"}}, then "done" (the channel keeps unread messages only on "done"). The child's exit waits
//     for fd 3 to be read to its end, bounded by TERM_MS. Only what the host itself refuses (a line over the bound, or
//     not JSON, a page that doesn't read, a revocation, the host stopping) closes "error" at once.
//   - Shares: {agent, owner (the person attachment that shared), not_after_ms, gen}, never persisted. An agent attaches
//     only under a live share for exactly that session and that agent, at most once at a time, and every message of
//     its attachment is checked against the share's generation before it is written (the session lock is this
//     process's single thread: the check and the write are one step). Revocation (Stop sharing, the owner's close,
//     the owner's record expiring, the last person leaving) bumps the generation, deletes the share and closes the
//     agent's attachment at once, on the same ordered fd.
//   - With no attachment left, the child lives an idle grace (idleMs, host.json kernel_session_idle_ms, 30 min), then
//     ends as kernel children do; no share survives into the grace, and no agent may attach during it.
import { spawn as nodeSpawn } from "node:child_process";
import { startKernelChild, FRAME, TERM_MS, KILL_MS, capBytes, closeRecord, exitCodeOf } from "./kernel-provider.mjs";

export const MAX_SESSIONS = 8;
export const MAX_ATTACH = 8;
export const QUEUE_BYTES = 8 * 1024 * 1024;
export const IDLE_MS = 30 * 60_000;
export const LINE_MAX = FRAME + 64; // (one fd 3 line: a message of at most FRAME bytes and the {p, m} around it)
const TIMER_MAX = 2 ** 31 - 1; // (setTimeout's longest delay)
const AGENT_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const enc = new TextEncoder(), dec = new TextDecoder();

/**
 * The session table. o: the provider's options (cmd, env, workdir, log), plus spawn, killGroup, clock (tests), idleMs,
 * audit(line). Returns { accept(meta), attachPerson(hubSession, stream, meta), share({key, agent, owner}),
 * unshare({key, agent}), attachAgent({key, agent, stream}), list(agent), stop() (a promise: true once every child's
 * leader is gone, false if one isn't within TERM_MS + KILL_MS and a margin) }.
 */
/** true once every promise has settled and none settled false (a group not proven gone), false otherwise or if they
 * haven't within ms. The bound's timer is a real one (a drain must wait for it even with nothing else alive) and is
 * cleared the moment they settle, so it never holds the process past its bound. */
export function allWithin(ps, ms, clock = { setTimeout, clearTimeout }) {
  let t;
  const bound = new Promise((r) => { t = clock.setTimeout(() => r(false), ms); });
  return Promise.race([Promise.all(ps).then((vs) => vs.every((v) => v !== false)), bound]).finally(() => clock.clearTimeout(t));
}

export function kernelSessions(o = {}, deps = {}) {
  // (host.json kernel_sessions_max; the module's MAX_SESSIONS when none is given)
  const maxSessions = Number.isSafeInteger(o.maxSessions) && o.maxSessions > 0 ? o.maxSessions : MAX_SESSIONS;
  const clock = deps.clock ?? { setTimeout: (f, ms) => setTimeout(f, ms), clearTimeout: (h) => clearTimeout(h), now: () => Date.now() };
  const log = o.log ?? (() => {});
  const audit = o.audit ?? ((line) => log(`audit: ${line}`));
  const idleMs = Number.isSafeInteger(o.idleMs) && o.idleMs >= 0 ? o.idleMs : IDLE_MS;
  const childDeps = {
    spawn: deps.spawn ?? nodeSpawn,
    killGroup: deps.killGroup ?? ((pgid, sig) => { if (Number.isSafeInteger(pgid) && pgid > 1) { try { process.kill(-pgid, sig); } catch {} } }),
    clock, log,
  };
  const sessions = new Map(); // key -> session
  const exiting = new Set(); // sessions whose engine exited, while fd 3 is read to its end (out of `sessions`)
  const draining = new Set(); // pages the child ended, still delivering their queue (stop() closes them too)
  // (sessions the child ended gracefully while an agent's page still drains: out of the table, but their shares and
  //  expiry kept until that page is done, so Stop sharing and the share's window still reach it (#294))
  const lingering = new Set();
  const leaders = new Set(); // (every child's leader still alive, ended or not: stop() waits on them)

  /** A new session's child, and the reader of its fd 3. */
  function create(key, lang, title) {
    const s = { key, lang, title: title ?? null, child: null, attachments: new Map(), nextP: 1, shares: new Map(), gen: 0, idle: null, ended: false,
      full: false, waiters: new Set(), exited: false, drainTimer: null };
    const child = startKernelChild(o, childDeps, ["--pages"], `kernel session ${key.slice(0, 8)}`, () => end(s, "error", "the kernel could not start"));
    if (child.error) return { error: child.error };
    s.child = child;
    leaders.add(child.gone);
    child.gone.then(() => leaders.delete(child.gone));
    const io = child.io;
    io?.on("error", () => {});
    let buf = "";
    io?.setEncoding("utf8");
    io?.on("data", (chunk) => {
      buf += chunk;
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 1);
        if (Buffer.byteLength(line) > LINE_MAX) return end(s, "error", "the kernel sent a line over the frame bound");
        if (line) fromChild(s, line);
      }
      if (Buffer.byteLength(buf) > LINE_MAX) end(s, "error", "the kernel sent a line over the frame bound");
    });
    // (the child's exit: what it wrote before is still read, fd 3 to its end, bounded by TERM_MS for an fd 3 something
    //  else holds open; then every page gets its replies, the exit message and "done")
    const ioDone = io ? new Promise((r) => { io.on("end", r); io.on("close", r); }) : Promise.resolve();
    child.exited.then(async (st) => {
      // (the engine is gone: out of the table at once, so a page that opens the same key now gets a new child, never
      //  this one's exit; the pages already here still get what fd 3 holds. Until it ends it stays in `exiting`, where
      //  stop(), unshare and personAttachment still reach it, and it still counts toward MAX_SESSIONS)
      if (s.ended) return;
      s.exited = true;
      if (sessions.get(key) === s) sessions.delete(key);
      exiting.add(s);
      await Promise.race([ioDone, new Promise((r) => { s.drainTimer = clock.setTimeout(r, TERM_MS); })]);
      endGraceful(s, exitCodeOf(st), "the kernel exited");
    });
    sessions.set(key, s);
    audit(`session ${key} created (${lang})`);
    return { session: s };
  }

  /** One line from the child: an attachment's message or close, or the session's last line. */
  function fromChild(s, line) {
    let x;
    try { x = JSON.parse(line); } catch { return end(s, "error", "the kernel sent a line that isn't JSON"); }
    if (x && typeof x === "object" && !("p" in x)) {
      const m = closeRecord(line);
      if (m) return endGraceful(s, Number.isSafeInteger(m.close) ? m.close : 255, m.reason ?? "");
      return end(s, "error", "the kernel sent a line of no kind");
    }
    const a = s.attachments.get(x?.p);
    if (!a) return; // (an attachment already gone here: its close crossed this line)
    if (a.peerDone && !(x.close && typeof x.close === "object")) return; // (its page took its last reply: a "done" close)
    if (x.close && typeof x.close === "object") {
      const code = x.close.code;
      return settle(s, a, Number.isSafeInteger(code) ? code : 255, typeof x.close.reason === "string" ? x.close.reason : "");
    }
    if (!("m" in x)) return end(s, "error", "the kernel sent a line of no kind");
    if (a.gone) return;
    const bytes = enc.encode(JSON.stringify(x.m));
    a.queued += bytes.length;
    if (a.queued > QUEUE_BYTES) return detach(s, a, "error", "1013 the page isn't reading its answers", true);
    a.queue.push(bytes);
    pump(s, a);
  }

  /** An attachment's messages, one at a time at its stream's credit pace; an ending attachment's last ones too, then
   * its end (the exit message unless 1000, then "done"). */
  async function pump(s, a) {
    if (a.pumping) return;
    a.pumping = true;
    while (a.queue.length && !a.dead) {
      const bytes = a.queue.shift();
      a.queued -= bytes.length;
      try { await a.stream.send(bytes); } catch {
        if (a.gone) { a.dead = true; undrain(a); a.queue.length = 0; a.queued = 0; }
        else if (a.peerDone) { a.queue.length = 0; a.queued = 0; } // (its own "done": the kept inbox is still written)
        else detach(s, a, "error", "the page's stream ended", true);
        break;
      }
    }
    a.pumping = false;
    if (a.ending && !a.dead && !a.queue.length) finishPage(a);
  }

  /** An ending attachment, its queue delivered: one last {"exit":{code, reason}} unless the code is 1000, then "done". */
  async function finishPage(a) {
    if (a.dead) return;
    a.dead = true;
    // (still in `draining` while its exit message waits for credit: stop() closes it then too)
    const { code, reason } = a.ending;
    if (code !== 1000) {
      try { await a.stream.send(enc.encode(JSON.stringify({ exit: { code, reason: capBytes(String(reason)) } }))); }
      catch { undrain(a); try { a.stream.close("error", "the page's stream ended"); } catch {} return; }
    }
    if (!undrain(a)) return; // (stop() closed it while the exit message waited)
    try { a.stream.close("done"); } catch {}
  }

  /** A line to the child, in order. fd 3 past its buffer: s.full until it drains, and the feeds waiting on it (each
   * one waiter in s.waiters, woken by the drain, the session's end, or its own page's end) wait. */
  function writeLine(s, line) {
    if (s.ended) return;
    let ok = true;
    try { ok = s.child.io.write(line + "\n"); } catch { return; }
    if (!ok && !s.full) {
      s.full = true;
      // (both listeners removed whichever fires, so repeated fills never pile them up on fd 3)
      const io = s.child.io;
      const go = () => { io.off("drain", go); io.off("close", go); s.full = false; wakeAll(s); };
      io.on("drain", go);
      io.on("close", go);
    }
  }
  function wakeAll(s) { for (const w of [...s.waiters]) w(); }
  /** A page out of `draining`; a lingering session whose last agent page is done drops its shares then (true: it
   * was still draining). */
  function undrain(a) {
    const had = draining.delete(a);
    const s = a.session;
    if (lingering.has(s) && ![...draining].some((x) => x.session === s && x.actor !== "person")) dropShares(s);
    return had;
  }
  /** Every share of a session and its expiry timer gone (the session's end, or a lingering session's last agent page). */
  function dropShares(s) {
    for (const sh of [...s.shares.values()]) clock.clearTimeout(sh.expiry);
    s.shares.clear();
    lingering.delete(s);
  }
  /** One feed's wait for fd 3's room: a single waiter, never a callback per wait on anything longer-lived. */
  function roomFor(s, a) {
    return new Promise((r) => { const w = () => { s.waiters.delete(w); a.wake = null; r(); }; s.waiters.add(w); a.wake = w; });
  }
  function toChild(s, obj) { writeLine(s, JSON.stringify(obj)); }

  /** An attachment opened: its page number, its actor told to the child, its stream read into fd 3. */
  function attach(s, stream, actor, share) {
    if (s.attachments.size >= MAX_ATTACH) { stream.close("error", `at most ${MAX_ATTACH} pages on a session`); return null; }
    if (s.idle) { clock.clearTimeout(s.idle); s.idle = null; }
    const a = { p: s.nextP++, session: s, actor, stream, queue: [], queued: 0, pumping: false, gone: false, dead: false, ending: null, share };
    s.attachments.set(a.p, a);
    // (the page's own end other than "done", a cancel or an abort, is seen even while its feed waits for fd 3's room: it
    //  detaches at once, so a sharing page's shares are revoked then, not when fd 3 drains. A "done" close keeps the
    //  channel's unread inbox, which the feed still reads and writes, as the private provider does; after the host's
    //  own close this is a no-op. One subscription per stream)
    stream.closed?.then?.((r) => {
      if (r?.reason !== "done") return detach(s, a, "cancel", undefined, true);
      // (a "done" close: its kept inbox is still written, but the page takes nothing more, so its replies are dropped,
      //  and its shares end now, as any owner's close revokes at once)
      if (a.gone) return;
      a.peerDone = true;
      a.queue.length = 0;
      a.queued = 0;
      if (a.actor === "person") revokeFor(s, a);
    }, () => detach(s, a, "cancel", undefined, true));
    toChild(s, { p: a.p, open: { actor } });
    audit(`session ${s.key} page ${a.p} attached (${actor})`);
    return a;
  }

  /** Read one attachment's stream into fd 3 until it ends: each message parsed, re-serialized and its line measured;
   * the next taken only once fd 3 has room; an agent's checked against its share right before its write (one step on
   * this process's single thread). */
  async function feed(s, a) {
    try {
      for await (const msg of a.stream) {
        // (after the engine's exit nothing more is written to fd 3, as the private provider's input closes then)
        if (a.gone || s.ended || s.exited) continue;
        const bytes = msg instanceof Uint8Array ? msg : enc.encode(String(msg));
        if (bytes.length > FRAME) { detach(s, a, "error", `a kernel message is at most ${FRAME} bytes`, true); continue; }
        let m;
        try { m = JSON.parse(dec.decode(bytes)); } catch { detach(s, a, "error", "a kernel message is one JSON message", true); continue; }
        // (re-serialized, a message can grow: 9e20 is 21 characters, an invalid UTF-8 byte 3; only this page is refused)
        const line = JSON.stringify({ p: a.p, m });
        if (Buffer.byteLength(line) > LINE_MAX) { detach(s, a, "error", `a kernel message is at most ${FRAME} bytes as the kernel reads it`, true); continue; }
        while (s.full && !s.ended && !a.gone) await roomFor(s, a);
        if (a.gone || s.ended || s.exited) continue;
        if (a.share && !shareLive(s, a.share)) { detach(s, a, "error", "the share was revoked", true); continue; }
        writeLine(s, line);
        // (and the next message is taken from the stream only once fd 3 has room again, as the private provider's)
        while (s.full && !s.ended && !a.gone) await roomFor(s, a);
      }
    } catch {}
    detach(s, a, "done", undefined, true);
  }

  /** A share is live while it is the table's share for its agent (a revocation deletes it) and inside its window. */
  function shareLive(s, share) {
    return !s.ended && s.shares.get(share.agent) === share && (share.not_after_ms === null || clock.now() < share.not_after_ms);
  }

  /** An attachment the host closes at once (its stream ended, a refusal, a page that doesn't read, a revocation): its
   * queue dropped, the child told, the stream closed with the reason. */
  function detach(s, a, reason, detail, tellChild) {
    if (a.gone) return;
    a.gone = true;
    a.dead = true;
    a.wake?.();
    a.queue.length = 0;
    a.queued = 0;
    if (tellChild) toChild(s, { p: a.p, close: { reason: String(detail ?? reason).slice(0, 120) } });
    try { a.stream.close(reason, detail); } catch {}
    audit(`session ${s.key} page ${a.p} detached (${a.actor}): ${detail ?? reason}`);
    leave(s, a);
  }

  /** An attachment the child ends (its close of the page, or the session's end): it takes no more input, its queue is
   * still delivered, then its end (pump, finishPage). */
  function settle(s, a, code, reason) {
    if (a.gone) return;
    a.gone = true;
    a.ending = { code, reason };
    draining.add(a);
    a.wake?.();
    audit(`session ${s.key} page ${a.p} ended (${a.actor}): ${code} ${capBytes(String(reason))}`.trim());
    leave(s, a);
    pump(s, a);
  }

  /** An attachment out of the table: the owner's shares revoked; the session idle if it was the last. */
  function leave(s, a) {
    s.attachments.delete(a.p);
    // (once the session has ended, a person page settling with it isn't the owner closing: a lingering session's shares
    //  end at Stop sharing, their window, the host's stop, or when the agent's page is done)
    if (a.actor === "person" && !s.ended) revokeFor(s, a);
    // (one idle timer: the last person's detach revokes its shares first, which detaches the agent and may start it)
    if (!s.attachments.size && !s.ended && !s.idle) s.idle = clock.setTimeout(() => end(s, "done"), idleMs);
  }

  /** A person page leaving (or its "done" close): the shares it made revoked. (Every share's owner is a person page
   * that still reads, since that page's leaving or "done" close revokes its shares; so once no such page is left, no
   * share is either, and there is nothing more to revoke: #293.) */
  function revokeFor(s, a) {
    for (const sh of [...s.shares.values()]) if (sh.owner === a) revoke(s, sh.agent, "the sharing page closed");
  }

  /** A share's expiry: a timer of at most TIMER_MAX, re-armed until the real not_after_ms (a window past 24.8 days). */
  function armExpiry(s, sh) {
    const left = sh.not_after_ms - clock.now();
    if (left <= 0) { revoke(s, sh.agent, "the sharing session expired"); return; }
    sh.expiry = clock.setTimeout(() => { if (s.shares.get(sh.agent) === sh) armExpiry(s, sh); }, Math.min(left, TIMER_MAX));
  }

  /** A share revoked: the generation bumped and the share gone, then the agent's attachment closed. */
  function revoke(s, agent, why) {
    const sh = s.shares.get(agent);
    if (!sh) return false;
    s.shares.delete(agent);
    s.gen++;
    clock.clearTimeout(sh.expiry);
    audit(`session ${s.key} share with agent:${agent} revoked: ${why}`);
    for (const a of [...s.attachments.values()]) if (a.actor === `agent:${agent}`) detach(s, a, "error", `revoked: ${why}`, true);
    // (and the agent's page the child already ended, still delivering its queue: nothing more reaches it after a revoke)
    for (const a of [...draining]) {
      if (a.session !== s || a.actor !== `agent:${agent}`) continue;
      a.dead = true; a.queue.length = 0; a.queued = 0; undrain(a);
      try { a.stream.close("error", `revoked: ${why}`); } catch {}
    }
    return true;
  }

  /** The live session of a key, then any of its sessions still exiting or lingering. */
  function byKey(key) { return [sessions.get(key), ...[...exiting, ...lingering].filter((x) => x.key === key)].filter(Boolean); }

  /** The session over: no shares, out of the table, fd 3's waiters released, the child ended (TERM, then KILL, to its
   * group). */
  function close(s, keepShares = false) {
    s.ended = true;
    if (s.idle) clock.clearTimeout(s.idle);
    if (!keepShares) dropShares(s);
    if (sessions.get(s.key) === s) sessions.delete(s.key);
    exiting.delete(s);
    clock.clearTimeout(s.drainTimer);
    s.full = false;
    wakeAll(s);
    s.child?.finish();
  }

  /** The session ends at once, as the host decides (a line it refuses, the host stopping): every page closed with the
   * reason, its queue dropped. */
  function end(s, reason, detail) {
    if (s.ended) return;
    close(s);
    for (const a of [...s.attachments.values()]) { a.gone = true; a.dead = true; a.queue.length = 0; try { a.stream.close(reason, detail); } catch {} }
    s.attachments.clear();
    audit(`session ${s.key} ended: ${detail ?? reason}`);
  }

  /** The session ends as the child ends it (its last close line, or its exit): every page gets its queue, then the
   * exit message unless the code is 1000, then "done". */
  function endGraceful(s, code, reason) {
    if (s.ended) return;
    close(s, true);
    for (const a of [...s.attachments.values()]) settle(s, a, code, reason);
    // (an agent's page still delivering what the kernel produced under its share: the shares stay reachable until it is
    //  done (#294); pump may already have finished it, so this asks draining, not the attachments)
    if ([...draining].some((x) => x.session === s && x.actor !== "person")) lingering.add(s);
    else dropShares(s);
    audit(`session ${s.key} ended: ${code} ${capBytes(String(reason))}`.trim());
  }

  return {
    /** The open's check for a named session (the provider has checked the meta's form and the host scope). */
    accept(_meta) {
      // (the refusals a session makes, another lang, the caps, are said in words when the stream opens: attachPerson)
      return true;
    },
    /** A person's host-scope kernel stream on a named session. */
    async attachPerson(hubSession, stream, meta) {
      const lang = meta.lang ?? "sage";
      let s = sessions.get(meta.session);
      if (s && s.lang !== lang) { stream.close("error", `the session is ${s.lang}`); return; }
      if (!s) {
        if (sessions.size + exiting.size >= maxSessions) { stream.close("error", `at most ${maxSessions} named sessions on this host`); return; }
        const r = create(meta.session, lang, meta.title);
        if (r.error) { stream.close("error", r.error); return; }
        s = r.session;
      }
      const a = attach(s, stream, "person", null);
      if (!a) return;
      // (who it is: its hub session and its stream's id there, for the share op's lookup; the window from that hub
      //  session's verified record, never from an op)
      a.hub = hubSession;
      a.streamId = stream.id;
      a.notAfter = Number.isSafeInteger(hubSession?.record?.not_after_ms) ? hubSession.record.not_after_ms : null;
      await feed(s, a);
    },
    /** The person's share of a session with one agent, from that person's own attachment: the owner (returns the
     * share's generation, or {error}). */
    share({ key, agent, owner }) {
      const s = sessions.get(key);
      if (!s || s.ended) return { error: "no such session" };
      if (typeof agent !== "string" || !AGENT_ID_RE.test(agent)) return { error: "a bad agent id" };
      const a = [...s.attachments.values()].find((x) => x === owner || x.p === owner);
      // (a page that has closed, even "done" with its last input still being written, shares nothing more)
      if (!a || a.actor !== "person" || a.gone || a.peerDone) return { error: "only a person's page on the session shares it" };
      if (s.shares.has(agent)) revoke(s, agent, "shared again");
      const sh = { agent, owner: a, not_after_ms: a.notAfter ?? null, gen: ++s.gen, expiry: null };
      // (the owner's record's window, a timer of its own; the listener also ends that browser session then)
      s.shares.set(agent, sh);
      if (sh.not_after_ms !== null) armExpiry(s, sh);
      audit(`session ${key} shared with agent:${agent} by page ${a.p}`);
      return { gen: s.gen };
    },
    /** Stop sharing: the share revoked, and the agent's attachment closed, before this returns. With `hub`, only the
     * owner's own hub session may (the op's caller). */
    unshare({ key, agent, hub }) {
      // (the key's live session and any still exiting: each share with this agent that the caller made is revoked, so a
      //  re-opened key's new share never blocks the old owner's Stop sharing, and is kept when it isn't the caller's)
      const held = byKey(key).filter((x) => x.shares.has(agent));
      if (!held.length) return { revoked: false };
      const mine = hub === undefined ? held : held.filter((x) => x.shares.get(agent).owner.hub === hub);
      if (!mine.length) return { error: "only the page that shared it stops sharing it" };
      let revoked = false;
      for (const s of mine) revoked = revoke(s, agent, "stop sharing") || revoked;
      return { revoked, gen: mine[0].gen };
    },
    /** The person's attachment that a fleet op names: its hub session and its kernel stream's id there; null unless
     * it is a live person attachment of that session key. */
    personAttachment(hub, streamId, key) {
      for (const s of byKey(key)) {
        if (s.ended) continue;
        for (const a of s.attachments.values()) if (a.actor === "person" && !a.gone && !a.peerDone && a.hub === hub && a.streamId === streamId) return a;
      }
      return null;
    },
    /** The agent tool's attachment: only under a live share, at most one per agent per session. */
    async attachAgent({ key, agent, stream }) {
      const s = sessions.get(key);
      const sh = s?.shares.get(agent);
      if (!s || s.ended || !sh || !shareLive(s, sh)) { stream.close("error", "this session isn't shared with this agent"); return; }
      if ([...s.attachments.values()].some((x) => x.actor === `agent:${agent}`)) { stream.close("error", "this agent is attached to this session already"); return; }
      const a = attach(s, stream, `agent:${agent}`, sh);
      if (!a) return;
      await feed(s, a);
    },
    /** The sessions shared with this agent now: {key, lang, title} (title null when the first page gave none). */
    list(agent) {
      const out = [];
      for (const s of sessions.values()) { const sh = s.shares.get(agent); if (sh && shareLive(s, sh)) out.push({ key: s.key, lang: s.lang, title: s.title }); }
      return out;
    },
    stop() {
      for (const s of [...sessions.values(), ...exiting]) end(s, "error", "the host is stopping");
      for (const a of [...draining]) { a.dead = true; a.queue.length = 0; a.queued = 0; try { a.stream.close("error", "the host is stopping"); } catch {} }
      draining.clear();
      for (const s of [...lingering]) dropShares(s);
      // (every child is on its way out now (end of input, TERM at TERM_MS, KILL after KILL_MS): settled once each
      //  leader is gone, which its own KILL timer brings about; bounded, so a stop never hangs its caller)
      return allWithin([...leaders], TERM_MS + KILL_MS + 2000, clock);
    },
    /** (tests) */
    _sessions: sessions,
    maxSessions, // (the cap in force, read only: host.json's kernel_sessions_max, else MAX_SESSIONS)
    _lingering: lingering,
  };
}
