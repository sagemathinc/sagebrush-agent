// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404): shipped behind its API for M0.5 (William, Dec 1 2026:
// no Python on the agent host; unreviewed code is fine while tracked), for a SEC pass after M1.
//
// The host's kernel provider: one `kernel` stream (streams mode, host scope, past dispatch's decideOpen) is one child
// `<kernel_cmd> --gateway-fd 3 --dir <workdir>` (sagebrush's src/gateway-fd.ts: the local gateway for one page, all
// four kernel modes), spawned when the stream is accepted.  The contract with the eval client (lib/fleet/client/eval.mjs):
//   - each stream message is exactly one gateway JSON message (UTF-8, no newline), both ways: "\n" is added into fd 3
//     and fd 3's output is split on "\n"; one child per stream, so no relay generations or {"relay":...} controls;
//   - a message over FRAME bytes, or holding a newline, is refused in words: the stream closes "error"; so is a line
//     from the child over FRAME (never forwarded);
//   - fd 3 is read one message at a time: the next line is taken only after the stream accepted the last (credit);
//   - the child's {close, reason} line ends the stream: 1000 "done"; anything else sends one last message
//     {"exit":{"code":<close>,"reason":<reason, at most 120 bytes of UTF-8, cut on a code point>}} and then "done", and
//     a child that exits without one sends {"exit":{"code":<status>,"reason":"the kernel exited"}} and then "done": the
//     error is data, so the channel keeps every reply before it (#283; only "done" keeps unread messages);
//   - the child is a tiny shell LEADER (LEADER below) that runs the engine in its own process group and outlives it until
//     the group's final SIGKILL, so the group's id can't be reused and every signal is one killpg: the stream's end (or
//     the session's, or the engine's own exit) is end-of-input on fd 3, then SIGTERM to the group 2 s later and SIGKILL
//     2 s after that; a subprocess the kernel started, even one forked after the SIGTERM, dies with the group;
//   - the child's stdout and stderr go to the host log, at most LOG_BYTES per stream, then one line that the rest
//     was dropped;
//   - the open's meta {lang?} is advisory (sage, python, magma, matlab): the client chooses the mode per g.run;
//   - a cancel from the page (the stream closed by the page) ends delivery at once: output not yet delivered, even a
//     completed reply waiting for credit, is dropped by design, since the page no longer wants the stream;
//   - the engine's exit status is reported as the leader's wait gives it (the exit message's code; a signal shows as
//     128 + its number), never reinterpreted.
import { spawn as nodeSpawn } from "node:child_process";
import { StringDecoder } from "node:string_decoder";
import { accessSync, constants, statSync } from "node:fs";
import { join } from "node:path";
import { constants as osConstants } from "node:os";

export const FRAME = 2.25 * 1024 * 1024 + 64 * 1024; // sagebrush's PAIR_LIMITS.frame: a run's body and its envelope
export const LOG_BYTES = 64 * 1024;
export const TERM_MS = 2000;
export const KILL_MS = 2000;
export const LANGS = Object.freeze(["sage", "python", "magma", "matlab"]);
// (the default is the `sagebrush` found on PATH, run directly: npx runs a package's bin in a child that inherits only
//  fds 0-2, so the gateway would never get fd 3. Only absolute PATH entries are searched, by design: a relative entry
//  would resolve against the host's working directory, the classic PATH-hijack shape)
export const DEFAULT_BIN = "sagebrush";

/** An executable `name` in PATH's directories, or null. */
export function findOnPath(name, envPath = process.env.PATH ?? "") {
  for (const dir of envPath.split(":")) {
    if (!dir || !dir.startsWith("/")) continue; // (absolute entries only: see DEFAULT_BIN)
    const f = join(dir, name);
    try { accessSync(f, constants.X_OK); if (statSync(f).isFile()) return f; } catch {}
  }
  return null;
}

/** A gateway line that is the close record: a JSON object whose keys are exactly close (a number) and, optionally,
 * reason (a string), in any order, with any whitespace and any JSON escaping of its keys; null otherwise. Any line
 * can be one, whatever its length up to the frame bound (Codex, aaad1ff0: a 4,097-byte close-1000 record, an escaped
 * key and a padded record were all forwarded as replies when only short lines naming "close" literally were parsed). */
export function closeRecord(line) {
  let m;
  try { m = JSON.parse(line); } catch { return null; }
  if (!m || typeof m !== "object" || Array.isArray(m) || typeof m.close !== "number") return null;
  const keys = Object.keys(m);
  if (!keys.every((k) => k === "close" || k === "reason") || (m.reason !== undefined && typeof m.reason !== "string")) return null;
  return m;
}

// The leader (sh, its argv after "sb-kernel-leader" the engine's): it runs the engine in the background (fd 3 the
// engine's only, fd 4 not given to it), closes its own fd 3, waits for the engine, says "exit <status>" once on fd 4,
// and then waits to be killed. Its TERM trap is a handler, not an ignore, so the engine gets the default action (an
// ignored signal would be inherited across exec); only the group's SIGKILL ends the leader.
/**
 * A promise of whether the group `pgid` emptied: true once no process of it is left (signal 0 finds none; members
 * SIGKILLed with their leader can linger as zombies a moment, until they're reaped), false if one still is after ms
 * (polled every 25 ms). Never signals 0 or 1.
 */
export function groupEnded(pgid, ms = 5000) {
  const alive = () => { if (!Number.isSafeInteger(pgid) || pgid <= 1) return false; try { process.kill(-pgid, 0); return true; } catch (e) { return e?.code === "EPERM"; } };
  return new Promise((r) => {
    const t0 = Date.now();
    const look = () => { if (!alive()) return r(true); if (Date.now() - t0 >= ms) return r(false); setTimeout(look, 25); };
    look();
  });
}

/**
 * Track one engine leader in the host's set `leaders` (the drain waits on it): `ended` is a promise of groupEnded's
 * answer. It leaves the set when it settles; a group not proven gone (false) leaves its pgid in `leaders.stale`, which
 * the drain checks again, so a timeout is never lost by the time the drain looks.
 */
export function trackLeader(leaders, ended, pgid) {
  if (!leaders) return;
  leaders.add(ended);
  ended.then((ok) => {
    leaders.delete(ended);
    if (ok === false && Number.isSafeInteger(pgid) && pgid > 1) (leaders.stale ??= new Set()).add(pgid);
  });
}

export const LEADER = 'S=$1; shift; trap ":" TERM; "$@" 4>&- & p=$!; exec 3>&-; while :; do wait "$p"; s=$?; kill -0 "$p" 2>/dev/null || break; done; ' +
  'echo "exit $s" >&4; exec 4>&-; while :; do "$S" 3600 & wait $!; done';
// (the leader's sleep, by absolute path, never PATH: a missing one would make its wait loop spin)
export const SLEEP_PATHS = Object.freeze(["/bin/sleep", "/usr/bin/sleep"]);
export function leaderSleep(paths = SLEEP_PATHS) {
  for (const f of paths) { try { accessSync(f, constants.X_OK); if (statSync(f).isFile()) return f; } catch {} }
  return null;
}

const enc = new TextEncoder();

/** At most `max` bytes of `s` as UTF-8, cut on a code-point boundary; a lone surrogate becomes U+FFFD first. */
export function capBytes(s, max = 120) {
  let out = "", n = 0;
  for (const cp of String(s).toWellFormed()) {
    const b = enc.encode(cp).length;
    if (n + b > max) break;
    out += cp;
    n += b;
  }
  return out;
}

/** A shared session's key (design/shared-kernel-session.md §1): the full sha256 of the notebook's canonical path, RFC
 * 4648 base32, lowercase, unpadded. */
export const SESSION_KEY_RE = /^[a-z2-7]{52}$/;
/** Why an open's meta is refused, or null: at most {lang, session, title}; lang one of LANGS; session a key; title a
 * display label of at most 64 characters, no control characters. */
export function metaError(meta) {
  if (meta === undefined || meta === null) return null;
  if (typeof meta !== "object" || Array.isArray(meta)) return "the meta must be an object";
  for (const k of Object.keys(meta)) if (k !== "lang" && k !== "session" && k !== "title") return `an unknown meta key ${JSON.stringify(k).slice(0, 40)}`;
  if (meta.lang !== undefined && !LANGS.includes(meta.lang)) return `lang must be one of ${LANGS.join(", ")}`;
  if (meta.session !== undefined && (typeof meta.session !== "string" || !SESSION_KEY_RE.test(meta.session))) return "a session key is 52 lowercase base32 characters";
  if (meta.title !== undefined && (typeof meta.title !== "string" || meta.title.length === 0 || meta.title.length > 64 || /[\u0000-\u001f\u007f-\u009f]/.test(meta.title) || !meta.title.isWellFormed())) return "a title is 1 to 64 characters (UTF-16 code units), well-formed, no control characters";
  if (meta.title !== undefined && meta.session === undefined) return "a title names a session";
  return null;
}

/** The exit message's code for an engine's exit: always an integer, as the page takes only one. A signal the leader
 * itself died of reads as 128 + its number, as a shell's wait reports it; anything else that isn't an integer is 255. */
export function exitCodeOf({ code, signal }) {
  return typeof signal === "string" ? 128 + (osConstants.signals[signal] ?? 0) : Number.isSafeInteger(code) ? code : 255;
}

/**
 * Start one engine child under the shell LEADER: its command (kernel_cmd, or sagebrush on kernel_env's PATH), fd 3 the
 * protocol, fd 4 the engine's exit status, stdout and stderr to the host log (LOG_BYTES, then one notice).  Returns
 * { error } or { leader, pgid, io, exited (a promise of {code, signal}), finish() (end of input, then SIGTERM at TERM_MS
 * and SIGKILL at TERM_MS + KILL_MS to the group, once), endedP, gone (the leader's exit), spawnFailed() }.  `extra`: arguments after
 * `--gateway-fd 3`; onSpawnFail: called once if the spawn itself fails.
 */
export function startKernelChild(o, { spawn, killGroup, clock, log }, extra, tagBase, onSpawnFail) {
  const given = Array.isArray(o.cmd) && o.cmd.length && o.cmd.every((x) => typeof x === "string") ? o.cmd : null;
  // (kernel_env's PATH, when it has one, even an empty one, is the one searched: it's the engine's PATH)
  const searchPath = o.env && Object.prototype.hasOwnProperty.call(o.env, "PATH") ? String(o.env.PATH) : process.env.PATH;
  const found = given ? null : findOnPath(DEFAULT_BIN, searchPath);
  const cmd = given ?? (found ? [found] : null);
  if (!cmd) return { error: "no kernel command: set kernel_cmd in host.json (no sagebrush on PATH)" };
  const sleepBin = (o.leaderSleep ?? leaderSleep)();
  if (!sleepBin) return { error: "the kernel can't start: no /bin/sleep or /usr/bin/sleep for its process-group leader" };
  const engine = [...cmd, "--gateway-fd", "3", ...extra, ...(o.workdir ? ["--dir", o.workdir] : [])];
  let leader;
  try {
    // (o.env: host.json kernel_env over this process's environment, e.g. SAGEBRUSH_ENGINE=native with the addon's path
    //  and sha256, so the engine is the native one or the start fails: no silent WebAssembly)
    leader = spawn("/bin/sh", ["-c", LEADER, "sb-kernel-leader", sleepBin, ...engine],
      { stdio: ["ignore", "pipe", "pipe", "pipe", "pipe"], detached: true, cwd: o.workdir, ...(o.env ? { env: { ...process.env, ...o.env } } : {}) });
  } catch (e) {
    return { error: `the kernel could not start: ${String(e?.message ?? e).slice(0, 160)}` };
  }
  const pgid = leader.pid;
  const io = leader.stdio[3], status = leader.stdio[4];
  let ended = false, logged = 0, dropped = false;
  const tag = `${tagBase} (group ${pgid ?? "?"})`;
  // (the host log: at most LOG_BYTES bytes of stdout and stderr together, then one notice)
  // (the cap is on what reaches the log, in bytes: invalid UTF-8 decodes to 3-byte U+FFFD, so the decoded text is
  //  measured and cut at a character boundary; a character split across chunks is decoded whole, and one still
  //  incomplete at the cap is dropped)
  const logOut = (name) => {
    const dec = new StringDecoder("utf8");
    const emit = (text) => {
      if (dropped) return;
      let tb = Buffer.from(text, "utf8");
      const over = logged + tb.length > LOG_BYTES;
      if (over) {
        let room = LOG_BYTES - logged;
        while (room > 0 && (tb[room] & 0xc0) === 0x80) room--;
        tb = tb.subarray(0, room);
        text = tb.toString("utf8");
      }
      logged += tb.length;
      if (text) log(`${tag} ${name}: ${text.replace(/\n$/, "")}`);
      if (over) { dropped = true; log(`${tag}: output past ${LOG_BYTES} bytes dropped`); }
    };
    const f = (chunk) => { if (!dropped) emit(dec.write(typeof chunk === "string" ? Buffer.from(chunk) : chunk)); };
    f.end = () => { if (!dropped) emit(dec.end()); };
    return f;
  };
  const outLog = logOut("stdout"), errLog = logOut("stderr");
  leader.stdout?.on("data", outLog);
  leader.stderr?.on("data", errLog);
  // (at each stream's end, a character left incomplete is flushed, as U+FFFD, within the cap)
  leader.stdout?.on("end", () => outLog.end());
  leader.stderr?.on("end", () => errLog.end());
  // (the end, once, whoever starts it: no more input on fd 3, then SIGTERM to the group at TERM_MS and SIGKILL at
  //  TERM_MS + KILL_MS; the leader holds the group until that SIGKILL, so both are one killpg on a group that is ours)
  let endedResolve;
  const endedP = new Promise((r) => (endedResolve = r));
  // (once the leader itself is gone, by the final SIGKILL or unexpectedly, its group id is no longer held: the timers
  //  are cancelled and that id is never signalled again)
  let leaderGone = false, termTimer = null, killTimer = null;
  const signalGroup = (sig) => { if (!leaderGone) killGroup(pgid, sig); };
  leader.on("exit", () => { leaderGone = true; clock.clearTimeout(termTimer); clock.clearTimeout(killTimer); });
  const finish = () => {
    if (ended) return;
    ended = true;
    endedResolve();
    // (end-of-input after whatever is queued; a write fd 3 isn't taking holds only that, never the signals below)
    try { io?.end(); } catch {}
    termTimer = clock.setTimeout(() => {
      signalGroup("SIGTERM");
      killTimer = clock.setTimeout(() => signalGroup("SIGKILL"), KILL_MS);
    }, TERM_MS);
  };
  // the engine's exit: the leader's one "exit <status>" line on fd 4 (or the leader's own end, or a failed spawn)
  let failed = false;
  const exited = new Promise((res) => {
    let sbuf = "";
    status?.setEncoding("utf8");
    status?.on("data", (c) => {
      sbuf += c;
      const m = /^exit (\d+)\n/.exec(sbuf);
      if (m) res({ code: Number(m[1]), signal: null }); // (as the leader's wait gives it: 128 + n for a signal)
      if (sbuf.length > 64) sbuf = "";
    });
    status?.on("error", () => {});
    leader.on("exit", (code, sig) => res({ code, signal: sig }));
    leader.on("error", (e) => {
      log(`${tag}: ${String(e?.message ?? e).slice(0, 200)}`);
      if (pgid === undefined) { failed = true; onSpawnFail?.(); res({ code: null, signal: null }); }
    });
  });
  // (the leader's own end: after the group's SIGKILL, or a failed spawn. o.leaders, the host's set of these, lets its
  //  drain wait until every engine group is gone before the host exits, so the TERM and KILL timers above always run)
  const gone = new Promise((r) => { leader.on("exit", r); leader.on("error", () => { if (pgid === undefined) r(); }); })
    .then(() => groupEnded(pgid));
  trackLeader(o.leaders, gone, pgid);
  return { leader, pgid, io, exited, finish, endedP, gone, isEnded: () => ended, spawnFailed: () => failed };
}

/**
 * The provider for hub.providers' "kernel": (session) => { run(stream, meta), accept(meta) }.  o: { cmd (argv array,
 * host.json's kernel_cmd; default DEFAULT_CMD), env (host.json's kernel_env, over this process's environment),
 * workdir, log(line), spawn, killGroup(pgid, signal), clock } (spawn, killGroup and clock are for tests).
 */
export function kernelProvider(o = {}) {
  const spawn = o.spawn ?? nodeSpawn;
  // (one killpg on the leader's group, never 0 or 1, which would be this process's group or every process)
  const killGroup = o.killGroup ?? ((pgid, sig) => { if (Number.isSafeInteger(pgid) && pgid > 1) { try { process.kill(-pgid, sig); } catch {} } });
  const clock = o.clock ?? { setTimeout: (f, ms) => setTimeout(f, ms), clearTimeout: (h) => clearTimeout(h) };
  const log = o.log ?? (() => {});
  return (_session) => ({
    accept(meta) {
      if (metaError(meta) !== null) return "forbidden";
      // (a named session: only with a session table, and only from the person's host-scope session, §1)
      if (meta && typeof meta === "object" && meta.session !== undefined) {
        if (!o.sessions || _session?.scope !== "host") return "forbidden";
        return o.sessions.accept(meta);
      }
      return true;
    },
    async run(stream, meta) {
      if (meta && typeof meta === "object" && typeof meta.session === "string" && o.sessions) return o.sessions.attachPerson(_session, stream, meta);
      let closedStream = false;
      const close = (reason, detail) => {
        if (closedStream) return;
        closedStream = true;
        try { stream.close(reason, detail); } catch {}
      };
      const child = startKernelChild(o, { spawn, killGroup, clock, log }, [], `kernel ${stream.id ?? ""}`, () => close("error", "the kernel could not start"));
      if (child.error) { stream.close("error", child.error); return; }
      const { io, exited, finish, endedP } = child;
      const spawnFailed = () => child.spawnFailed();
      io?.on("error", () => {}); // (a write after the engine ended: its exit says so)

      // child -> stream: one message per line, taken one at a time at the stream's pace; the {close} line ends the stream
      let buf = "", pumping = false, ioDone = !io;
      // (once the child has sent its close line or exited, page input is read and dropped: fd 3 is ended, and it is
      //  neither an error nor a reason to stop delivering what the child already sent)
      let inputClosed = false;
      const lines = [];
      let resolveDrained;
      const drained = new Promise((r) => (resolveDrained = r)); // (fd 3 at its end and every line delivered)
      // (an engine's error end, its close record other than 1000 or an exit without one, is DATA: one last message
      //  {"exit":{"code","reason"}}, then close "done", so every reply before it is still read; the channel discards
      //  unread messages on any close but "done" (fleet2's ruling on #283). False when the page's stream has ended.)
      const sendExit = async (code, reason) => {
        try { await stream.send(enc.encode(JSON.stringify({ exit: { code, reason: capBytes(String(reason ?? "")) } }))); return true; }
        catch { close("error", "the page's stream ended"); return false; }
      };
      const tooBig = () => { lines.length = 0; close("error", "the kernel sent a message over the frame bound"); finish(); };
      const pump = async () => {
        if (pumping) return;
        pumping = true;
        while (lines.length && !closedStream) {
          const line = lines.shift();
          const m = closeRecord(line);
          if (m) {
            const reason = typeof m.reason === "string" ? m.reason : "";
            // (the exit message's code is an integer, as for an exit: a close code that isn't one, 1013.5 or 1e309 (which
            //  JSON reads as Infinity), reads 255)
            if (m.close !== 1000 && !(await sendExit(Number.isSafeInteger(m.close) ? m.close : 255, reason))) { finish(); break; }
            close("done");
            finish();
            break;
          }
          try { await stream.send(enc.encode(line)); } catch { close("error", "the page's stream ended"); finish(); break; }
        }
        pumping = false;
        if (closedStream) lines.length = 0;
        if (!lines.length) { if (ioDone) resolveDrained(); else io.resume(); }
      };
      if (io) {
        io.setEncoding("utf8");
        io.on("data", (chunk) => {
          if (closedStream) return;
          buf += chunk;
          let i;
          while ((i = buf.indexOf("\n")) >= 0) {
            const line = buf.slice(0, i);
            buf = buf.slice(i + 1);
            // (the bound holds for every line, a close record too, whichever chunk its newline came in)
            if (Buffer.byteLength(line) > FRAME) return tooBig();
            if (closeRecord(line)) inputClosed = true;
            if (line) lines.push(line);
          }
          if (Buffer.byteLength(buf) > FRAME) return tooBig();
          // (nothing more is read until these are delivered: fd 3 goes at the stream's credit pace)
          if (lines.length) { io.pause(); pump(); }
        });
        const ioEnd = () => { if (ioDone) return; ioDone = true; if (!pumping && !lines.length) resolveDrained(); };
        io.on("end", ioEnd);
        io.on("close", ioEnd);
      } else resolveDrained();
      // (the engine's exit means no more input, never "stop delivering": the outcome waits until fd 3 is read to its end
      //  and every line delivered, however long credit takes. Only an fd 3 that something else keeps open, with nothing
      //  left to deliver, is bounded: TERM_MS after the exit, re-checked while lines wait for credit.)
      const held = exited.then(() => new Promise((r) => {
        const check = () => { if (!ioDone && !pumping && lines.length === 0) r(); else if (!ioDone) clock.setTimeout(check, TERM_MS); };
        clock.setTimeout(check, TERM_MS);
      }));
      const settled = Promise.all([exited, Promise.race([drained, held])]);
      settled.then(async ([{ code, signal }]) => {
        if (spawnFailed() || closedStream) return;
        if (await sendExit(exitCodeOf({ code, signal }), "the kernel exited")) close("done");
      });
      // (an engine that exits on its own: what it left in the group gets the same end, with the same grace)
      exited.then(() => { inputClosed = true; finish(); });

      // stream -> child: each message one line on fd 3; the next is taken only once fd 3 has room, and the stream's end
      // (or the kernel's) ends the wait
      if (io && !spawnFailed()) {
        try {
          let waiting = null, stopped = false;
          const wakeStop = () => { stopped = true; waiting?.(); };
          endedP.then(wakeStop);
          stream.closed?.then?.(wakeStop, wakeStop);
          // (never `break` once the stream is ours to finish: leaving the loop early calls the iterator's return(),
          //  which closes the stream "cancel"; the loop ends when the stream does)
          for await (const msg of stream) {
            if (child.isEnded() || spawnFailed() || inputClosed) continue;
            const bytes = msg instanceof Uint8Array ? msg : enc.encode(String(msg));
            if (bytes.length > FRAME) { close("error", `a kernel message is at most ${FRAME} bytes`); break; }
            if (bytes.includes(10)) { close("error", "a kernel message is one JSON message, with no newline"); break; }
            if (!io.write(Buffer.concat([bytes, Buffer.from("\n")]))) {
              // (a wait for room that the drain, fd 3's close or the stream's end wakes; its listeners are removed when
              //  it ends, and the end and close are subscribed once per stream (wakeStop), never once per write)
              await new Promise((r) => {
                const done = () => { io.off("drain", done); io.off("close", done); waiting = null; r(); };
                waiting = done;
                io.once("drain", done);
                io.once("close", done);
                if (stopped) done();
              });
            }
          }
        } catch {}
      }
      finish();
      await settled;
    },
  });
}
