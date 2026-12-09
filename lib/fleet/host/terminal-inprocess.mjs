// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404), as terminal-provider.mjs, whose contract it keeps.
//
// The host's terminal IN THIS PROCESS (Linux, under Bun: the compiled sagebrush-host): the same provider contract as
// terminal-provider.mjs (accept, run, PER_SESSION, the stream's messages and their protocol rules, the closes' words),
// without its /bin/sh leader and its helper process (a whole Bun runtime per terminal, about 45 MB). This process owns
// the PTY (pty-linux.mjs) and starts the command through the same exec step (pty-exec.mjs: a new session, the slave as
// its controlling terminal, the exact env and argv[0], default signals), so the command sees what it saw before.
// - Output goes at the stream's credit and is never dropped: the master is read by a stream that PAUSES while sends
//   wait (more than HOLD_BYTES queued here) or while the sustained-rate flow control (terminal-flow.mjs, cocalc-ai's)
//   holds it; paused, nothing is read, the PTY's buffer fills and the command's writes block.
// - Input: each data message is written to the master in order (asynchronously: a command that isn't reading its
//   input never blocks this process); a resize control is ioctl(TIOCSWINSZ).
// - The end (the command's exit, or the page's close): the tree rule over the terminal's session (SIGHUP to its group,
//   SIGTERM to every process of the session at TERM_MS, SIGKILL at KILL_MS, re-counted every 50 ms), then the master
//   drained, bounded (DRAIN_IDLE_MS without data, DRAIN_MAX_MS in all), then, if the command exited and the page is
//   still there, the exit control and close "done", "exited <code or signal>".
import { createReadStream, write as fsWrite } from "node:fs";
import { constants as osConstants, homedir } from "node:os";
import { findOnPath, trackLeader } from "./kernel-provider.mjs";
import { openPty, ptySupported, spawnOnPty } from "./pty-linux.mjs";
import { createTerminalFlowControl, FLOW_DEFAULTS } from "./terminal-flow.mjs";
import { DRAIN_IDLE_MS, DRAIN_MAX_MS, KILL_MS, TERM_MS, sessionPids } from "./terminal-helper.mjs";
import { CTRL_MAX, IN_MAX, OUT_MAX, PER_SESSION, killSessionDefault, loginShell, parseControl } from "./terminal-provider.mjs";

/** Output this process holds for the page before it stops reading the terminal (the helper's HOLD_MAX). */
export const HOLD_BYTES = 1024 * 1024;
/** How long a short read waits to be joined by the next ones before it is sent (the helper's 4 ms). */
const COALESCE_MS = 4;
const DATA = 0;
const CTRL = 1;

/** Whether the terminal can run in this process here (Linux, under Bun). */
export const inProcessTerminalSupported = () => ptySupported();

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const message = (tag, bytes) => {
  const out = new Uint8Array(1 + bytes.length);
  out[0] = tag;
  out.set(bytes, 1);
  return out;
};

/**
 * The provider: (session) => { run(stream, meta), accept(meta) }, as terminalProvider's. o: { cmd (host.json
 * terminal_cmd), workdir (kernel_workdir), env (the shell's own variables over this process's), log, leaders,
 * killSession (for tests) }.
 */
export function inProcessTerminalProvider(o = {}) {
  const log = o.log ?? (() => {});
  const killSession = o.killSession ?? killSessionDefault;
  const open = new WeakMap();
  const count = (session) => (session && typeof session === "object" ? open.get(session) ?? 0 : 0);
  return (session) => ({
    accept(meta) {
      if (!(meta === undefined || meta === null || (typeof meta === "object" && !Array.isArray(meta) && Object.keys(meta).length === 0))) return "forbidden";
      return count(session) >= PER_SESSION ? "limit" : true;
    },
    async run(stream, meta) {
      const keyed = session && typeof session === "object";
      if (count(session) >= PER_SESSION) {
        stream.close("error", "limit");
        return;
      }
      if (keyed) open.set(session, count(session) + 1);
      try {
        await runOne(stream, meta);
      } finally {
        if (keyed) open.set(session, Math.max(0, count(session) - 1));
      }
    },
  });

  async function runOne(stream) {
    const command = Array.isArray(o.cmd) && o.cmd.length && o.cmd.every((part) => typeof part === "string") ? o.cmd : loginShell();
    const environment = { ...process.env, TERM: "xterm-256color", ...(o.env ?? {}) };
    const shell = command[0].startsWith("/") ? command[0] : findOnPath(command[0], typeof environment.PATH === "string" ? environment.PATH : undefined) || findOnPath(command[0]);
    if (!shell) {
      stream.close("error", `no terminal: ${String(command[0]).slice(0, 80)} is not an executable file`);
      return;
    }
    let pty;
    let child;
    try {
      pty = openPty(80, 24);
      child = spawnOnPty(pty, [shell, ...command.slice(1)], { cwd: o.workdir ?? homedir(), env: environment, argv0: command[0] });
    } catch (error) {
      if (pty) {
        pty.closeSlave();
        pty.closeMaster();
      }
      log(`terminal: ${String(error?.message ?? error).slice(0, 200)}`);
      stream.close("error", "the terminal could not start");
      return;
    }
    const sessionId = child.pid;
    let closed = false;
    let ending = false;
    const close = (reason, detail) => {
      if (closed) return;
      closed = true;
      try {
        stream.close(reason, detail);
      } catch {
        /* (already ended) */
      }
    };

    // ---- output: master -> queue -> the stream, at its credit; reading pauses for either reason, never drops
    const queue = [];
    let queuedBytes = 0;
    let sending = false;
    const pauseReasons = new Set();
    const master = createReadStream(null, { fd: pty.masterFd, autoClose: false, highWaterMark: OUT_MAX });
    const setPaused = (reason, on) => {
      const wasPaused = pauseReasons.size > 0;
      if (on) pauseReasons.add(reason);
      else pauseReasons.delete(reason);
      const nowPaused = pauseReasons.size > 0;
      if (wasPaused !== nowPaused && !ending) {
        if (nowPaused) master.pause();
        else master.resume();
      }
    };
    const flow = createTerminalFlowControl({ ...FLOW_DEFAULTS, pause: () => setPaused("rate", true), resume: () => setPaused("rate", false) });
    const pump = async () => {
      if (sending) return;
      sending = true;
      while (queue.length && !closed) {
        const bytes = queue.shift();
        queuedBytes -= bytes.length;
        try {
          await stream.send(message(DATA, bytes));
        } catch {
          close("cancel");
          break;
        }
        if (queuedBytes <= HOLD_BYTES / 2) setPaused("backlog", false);
      }
      sending = false;
      drained?.();
    };
    let drained = null;
    let pending = [];
    let pendingBytes = 0;
    let flushTimer = null;
    const flushPending = () => {
      if (flushTimer) clearTimeout(flushTimer);
      flushTimer = null;
      if (!pendingBytes) return;
      const joined = Buffer.concat(pending);
      pending = [];
      pendingBytes = 0;
      for (let offset = 0; offset < joined.length; offset += OUT_MAX) queue.push(new Uint8Array(joined.subarray(offset, offset + OUT_MAX)));
      pump();
    };
    const masterEnded = new Promise((resolve) => {
      master.on("data", (chunk) => {
        flow.onData(chunk);
        // (coalesced, as the helper does: a PTY read is a few KB, and a burst goes out in messages of up to OUT_MAX)
        pending.push(chunk);
        pendingBytes += chunk.length;
        queuedBytes += chunk.length;
        if (pendingBytes >= OUT_MAX) flushPending();
        else flushTimer ??= setTimeout(flushPending, COALESCE_MS);
        if (queuedBytes > HOLD_BYTES) setPaused("backlog", true);
      });
      // (EIO is the master's end of input: no process has the slave open any more)
      master.on("end", resolve);
      master.on("error", resolve);
    });

    // ---- input: page -> master, in order, asynchronously
    let inputChain = Promise.resolve();
    const writeAll = (bytes) =>
      new Promise((resolve) => {
        const step = (offset) =>
          fsWrite(pty.masterFd, bytes, offset, bytes.length - offset, null, (error, written) => {
            if (error || offset + written >= bytes.length) resolve();
            else step(offset + written);
          });
        step(0);
      });
    const input = (bytes) => {
      const copy = Buffer.from(bytes);
      inputChain = inputChain.then(() => (ending ? undefined : writeAll(copy)));
    };

    // ---- the end
    let exitInfo = null;
    const exited = child.exited.then((code) => {
      const signal = child.signalCode ?? null;
      exitInfo = { t: "exit", code: signal ? null : code, signal: signal && signal in osConstants.signals ? signal : null };
    });
    let endPromise = null;
    const end = () => {
      endPromise ??= (async () => {
        ending = true;
        // the tree rule over the terminal's session
        try {
          process.kill(-sessionId, "SIGHUP");
        } catch {
          /* (gone) */
        }
        const startedAt = Date.now();
        for (;;) {
          const left = sessionPids(sessionId);
          if (!left.length && exitInfo) break;
          const elapsed = Date.now() - startedAt;
          if (elapsed >= KILL_MS) killSession(sessionId, "SIGKILL");
          else if (elapsed >= TERM_MS) killSession(sessionId, "SIGTERM");
          if (elapsed > KILL_MS + 3000) break; // (an unkillable process: report and go)
          await sleep(50);
        }
        // the master drained, bounded: then closing it hangs up any holder outside the session
        pty.closeSlave();
        flow.close();
        master.resume();
        await new Promise((resolve) => {
          let idleTimer = setTimeout(resolve, DRAIN_IDLE_MS);
          setTimeout(resolve, DRAIN_MAX_MS);
          master.on("data", () => {
            clearTimeout(idleTimer);
            idleTimer = setTimeout(resolve, DRAIN_IDLE_MS);
          });
          masterEnded.then(resolve);
        });
        master.removeAllListeners("data");
        master.destroy();
        pty.closeMaster();
        flushPending();
        // what was read goes to the page (at its credit), then the exit and "done"
        if (!closed) {
          while (sending || queue.length) {
            if (!sending) pump();
            await new Promise((resolve) => {
              drained = resolve;
            });
            drained = null;
          }
        }
        if (!closed && exitInfo) {
          try {
            await stream.send(message(CTRL, new TextEncoder().encode(JSON.stringify(exitInfo))));
          } catch {
            /* (the page left) */
          }
          close("done", `exited ${exitInfo.signal ?? exitInfo.code}`);
        }
      })();
      return endPromise;
    };
    trackLeader(o.leaders, exited.then(() => end()).then(() => true), sessionId);
    exited.then(() => end());
    stream.closed?.then?.(
      () => end(),
      () => end(),
    );

    try {
      for await (const raw of stream) {
        if (ending || closed) continue;
        const bytes = raw instanceof Uint8Array ? raw : new TextEncoder().encode(String(raw));
        if (bytes.length < 1) {
          close("error", "protocol");
          break;
        }
        const body = bytes.subarray(1);
        if (bytes[0] === DATA && body.length <= IN_MAX) {
          input(body);
          continue;
        }
        const control = bytes[0] === CTRL && body.length <= CTRL_MAX ? parseControl(body) : null;
        if (control) {
          pty.resize(control.cols, control.rows);
          continue;
        }
        close("error", "protocol");
        break;
      }
    } catch {
      /* (the stream ended) */
    }
    await end();
  }
}
