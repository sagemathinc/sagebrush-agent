// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404): the agent host's terminal, for the GPU pods (ruling
// Dec 2 2026: pods run the agent host for notebook, terminal and files).
//
// One terminal, run by bun (`bun terminal-helper.mjs <argv>`): the command in a pseudo-terminal from bun's own
// Bun.spawn({terminal}), so no native addon and no Python.  The PTY part is adapted from cocalc-ai's
// src/packages/project/conat/terminal/pty.ts (BunPty; Copyright Sagemath, Inc.; relicensed for Sagebrush by William
// Stein, Dec 1 2026, sagebrush/william-cocalc-ai-relicense).
//
// Its parent (terminal-provider.mjs) talks to it in frames, its output on fd 3 and the page's input on fd 5 (one
// direction each, so input after this process is gone never breaks the output still unread): a tag byte, a 4-byte
// big-endian length, then the payload (the stream's own tags, plus INFO):
//   0x00 + bytes   data: parent -> helper is input for the terminal; helper -> parent is the terminal's output
//                  (coalesced, at most OUT_MAX bytes a frame);
//   0x01 + JSON    control: parent -> helper {"t":"resize","cols":c,"rows":r}; helper -> parent, last,
//                  {"t":"exit","code":n|null,"signal":"SIGx"|null};
//   0x02 + JSON    INFO, helper -> parent only, first: {"sid": n}, the PTY session's id, so the parent's end reaches
//                  it too (it isn't in the parent's process group).
// Bounds: output the parent hasn't taken (fd 3 backed up past HOLD_MAX bytes) is DROPPED, not held, and once the
// parent catches up one line says so ("[output dropped]"), as the runner's terminal ring does: a `cat` of a big file
// can't grow memory.  (Not SIGSTOP: an interactive shell's job control would see its foreground job stop, put it in
// the background and abandon the rest of the command line; Bun.Terminal has no pause and no master fd to stop reading.)
// The end: fd 5's EOF (the stream ended), or the command's exit.  Then the tree rule over the terminal's session:
// SIGHUP to its process group, SIGTERM to every process of the session at TERM_MS, SIGKILL at KILL_MS, re-counted
// every 50 ms until none is left (so a job that traps HUP or TERM, or forks late, is caught); then the exit frame.
import { createReadStream, createWriteStream, readdirSync, readFileSync } from "node:fs";
import { constants } from "node:os";

export const OUT_MAX = 64 * 1024;
export const IN_MAX = 64 * 1024;
export const HOLD_MAX = 1024 * 1024;
export const TERM_MS = 500;
/** The provider's one variable to the helper: {env, argv0} as JSON (reserved: an inherited one is replaced). */
export const SPAWN_VAR = "SB_TERMINAL_SPAWN";
export const KILL_MS = 1500;
const DATA = 0, CTRL = 1, INFO = 2;

/** Every pid whose session id is `sid` (from /proc; empty where /proc isn't there). */
export function sessionPids(sid) {
  const out = [];
  let ents = [];
  try { ents = readdirSync("/proc"); } catch { return out; }
  for (const e of ents) {
    if (!/^\d+$/.test(e)) continue;
    let s;
    try { s = readFileSync(`/proc/${e}/stat`, "utf8"); } catch { continue; }
    const f = s.slice(s.lastIndexOf(")") + 2).split(" ");
    if (Number(f[3]) === sid) out.push(Number(e)); // (field 6, session, is the 4th after the state)
  }
  return out;
}

function frame(tag, payload) {
  const b = Buffer.allocUnsafe(5 + payload.length);
  b[0] = tag;
  b.writeUInt32BE(payload.length, 1);
  Buffer.from(payload.buffer, payload.byteOffset, payload.length).copy(b, 5);
  return b;
}

const NOTICE = Buffer.from("\r\n[output dropped: the page fell behind]\r\n");
/** The output path to the parent: a data frame, unless fd 3 holds more than HOLD_MAX unsent, when it is dropped;
 * the first frame after a drop is preceded by one NOTICE. */
export function outputSender(chan) {
  let dropping = false;
  const send = (buf) => { if (!chan.destroyed) chan.write(buf); };
  const out = (buf) => {
    if (chan.writableLength > HOLD_MAX) { dropping = true; return; }
    if (dropping) { dropping = false; send(frame(DATA, NOTICE)); }
    send(frame(DATA, buf));
  };
  /** At the end, before the exit frame: a drop not yet said is said now, whatever is queued. */
  out.last = () => { if (dropping) { dropping = false; send(frame(DATA, NOTICE)); } };
  return out;
}

export function validSize(n) { return Number.isInteger(n) && n >= 1 && n <= 1000; }

export async function main() {
  // (bun drops a "--" before the script's arguments, so the command is everything after the script; a leading "--"
  //  that does arrive is skipped)
  let argv = process.argv.slice(2);
  if (argv[0] === "--") argv = argv.slice(1);
  if (!argv.length) { process.stderr.write("terminal-helper: no command\n"); process.exit(2); }
  // (fds 3 and 5 are the parent's socketpair ends; bun's net.Socket({fd}) doesn't take one, so they're used as files)
  const rd = createReadStream(null, { fd: 5, autoClose: false });
  const chan = createWriteStream(null, { fd: 3, autoClose: false });
  let cols = 80, rows = 24, ending = false, out = [], outBytes = 0, flushTimer = null;
  let proc;
  // (the shell's environment: the host's own, TERM xterm-256color, then host.json's env over both, as given (an empty
  //  TERM stays empty); the provider's one reserved variable is taken out and never reaches the shell)
  const { [SPAWN_VAR]: specText, ...host } = process.env;
  let spec = {};
  try { const s = JSON.parse(specText ?? "{}"); if (s && typeof s === "object") spec = s; } catch { /* (none: the host's env only) */ }
  const given = spec.env && typeof spec.env === "object" ? Object.fromEntries(Object.entries(spec.env).filter(([, v]) => typeof v === "string")) : {};
  try {
    proc = Bun.spawn(argv, {
      cwd: process.cwd(),
      env: { ...host, TERM: "xterm-256color", ...given },
      ...(typeof spec.argv0 === "string" && spec.argv0 ? { argv0: spec.argv0 } : {}),
      terminal: { cols, rows, data: (_t, bytes) => onOutput(bytes), exit: () => {} },
    });
  } catch (e) {
    // (the command couldn't start: said in one line, then the exit a shell gives, 127)
    process.stderr.write(`terminal-helper: ${String(e?.message ?? e).slice(0, 200)}\n`);
    chan.write(frame(CTRL, Buffer.from(JSON.stringify({ t: "exit", code: 127, signal: null }))));
    chan.end(() => process.exit(0));
    return;
  }
  const sid = proc.pid; // (Bun.spawn with a terminal makes the child a session leader: its pid is the session id)
  chan.write(frame(INFO, Buffer.from(JSON.stringify({ sid }))));
  const signalSession = (sig, all) => {
    const pids = all ? sessionPids(sid) : [];
    try { process.kill(-sid, sig); } catch {}
    for (const p of pids) { try { process.kill(p, sig); } catch {} }
  };
  const send = (buf) => { if (!chan.destroyed) chan.write(buf); };
  const sendData = outputSender(chan);
  function flush() {
    flushTimer = null;
    while (out.length) {
      let n = 0, parts = [];
      while (out.length && n + out[0].length <= OUT_MAX) { n += out[0].length; parts.push(out.shift()); }
      if (!parts.length) { const b = out.shift(); parts.push(b.subarray(0, OUT_MAX)); out.unshift(b.subarray(OUT_MAX)); n = OUT_MAX; }
      outBytes -= n;
      sendData(Buffer.concat(parts));
    }
  }
  function onOutput(bytes) {
    out.push(Buffer.from(bytes));
    outBytes += bytes.length;
    if (outBytes >= OUT_MAX) flush();
    else if (!flushTimer) flushTimer = setTimeout(flush, 4); // (coalesce a burst into one frame)
  }
  // parent -> helper
  let inbuf = Buffer.alloc(0);
  const protocol = (why) => { process.stderr.write(`terminal-helper: protocol: ${why}\n`); end(); };
  rd.on("data", (chunk) => {
    inbuf = Buffer.concat([inbuf, chunk]);
    while (inbuf.length >= 5) {
      const tag = inbuf[0], len = inbuf.readUInt32BE(1);
      if ((tag !== DATA && tag !== CTRL) || len > IN_MAX) return protocol("a bad frame");
      if (inbuf.length < 5 + len) break;
      const body = inbuf.subarray(5, 5 + len);
      inbuf = inbuf.subarray(5 + len);
      if (ending) continue;
      if (tag === DATA) { try { proc.terminal.write(body); } catch {} continue; }
      let m;
      try { m = JSON.parse(body.toString("utf8")); } catch { return protocol("bad control JSON"); }
      if (m?.t === "resize" && validSize(m.cols) && validSize(m.rows) && Object.keys(m).length === 3) {
        cols = m.cols; rows = m.rows;
        try { proc.terminal.resize(cols, rows); } catch {}
      } else return protocol("an unknown control");
    }
  });
  rd.on("end", () => end());
  rd.on("error", () => end());
  chan.on("error", () => end());
  process.on("SIGTERM", () => end()); // (the provider's group SIGTERM: finish the tree rule; its SIGKILL ends us anyway)
  // the end: the tree rule over the terminal's session, then the exit frame
  let exitInfo = null;
  proc.exited.then((code) => {
    const name = proc.signalCode ?? null;
    exitInfo = { t: "exit", code: name ? null : code, signal: name };
    end();
  });
  let endedP = null;
  function end() {
    if (endedP) return endedP;
    ending = true;
    endedP = (async () => {
      signalSession("SIGHUP", false);
      const t0 = Date.now();
      while (true) {
        const left = sessionPids(sid);
        if (!left.length && exitInfo) break;
        const t = Date.now() - t0;
        if (t >= KILL_MS) signalSession("SIGKILL", true);
        else if (t >= TERM_MS) signalSession("SIGTERM", true);
        if (t > KILL_MS + 3000) break; // (an unkillable process: report and go)
        await new Promise((r) => setTimeout(r, 50));
      }
      if (flushTimer) { clearTimeout(flushTimer); }
      flush();
      try { proc.terminal.close(); } catch {}
      sendData.last();
      const info = exitInfo ?? { t: "exit", code: null, signal: null };
      if (info.signal !== null && !(info.signal in constants.signals)) info.signal = null;
      send(frame(CTRL, Buffer.from(JSON.stringify(info))));
      // (exit only once fd 3 has taken everything, the exit frame last: a slow page must still get the whole end of the
      //  output and the exit; the provider's group SIGTERM and SIGKILL bound a page that never reads)
      chan.end(() => process.exit(0));
    })();
    return endedP;
  }
}

if (import.meta.main) main();
