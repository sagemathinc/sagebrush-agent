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
//   - the child's {close, reason} line ends the stream: 1000 "done", anything else "error" with the reason; a child
//     that exits without one ends it "error", "the kernel exited (<code or signal>)";
//   - the stream's end (or the session's) is end-of-input on fd 3, then SIGTERM to the child's process group 2 s later
//     and SIGKILL 2 s after that (the child leads its own group: a kernel's subprocesses never outlive the stream);
//   - the child's stdout and stderr go to the host log, at most LOG_BYTES per stream, then one line that the rest
//     was dropped;
//   - the open's meta {lang?} is advisory (sage, python, magma, matlab): the client chooses the mode per g.run.
import { spawn as nodeSpawn } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";

export const FRAME = 2.25 * 1024 * 1024 + 64 * 1024; // sagebrush's PAIR_LIMITS.frame: a run's body and its envelope
export const LOG_BYTES = 64 * 1024;
export const TERM_MS = 2000;
export const KILL_MS = 2000;
export const LANGS = Object.freeze(["sage", "python", "magma", "matlab"]);
export const DEFAULT_CMD = Object.freeze(["npx", "--no-install", "sagebrush"]);

const enc = new TextEncoder();

/** The pids whose process group is `pgid` (Linux: /proc/<pid>/stat field 5), never this process; [] elsewhere. */
export function procGroupMembers(pgid) {
  if (!Number.isSafeInteger(pgid) || pgid <= 1) return [];
  let names = [];
  try { names = readdirSync("/proc"); } catch { return []; }
  const out = [];
  for (const n of names) {
    if (!/^\d+$/.test(n)) continue;
    try {
      const st = readFileSync(`/proc/${n}/stat`, "utf8");
      const f = st.slice(st.lastIndexOf(")") + 2).split(" "); // (after the command name, which may hold spaces)
      if (Number(f[2]) === pgid && Number(n) !== process.pid) out.push(Number(n));
    } catch {}
  }
  return out;
}

/** Why an open's meta is refused, or null: at most {lang}, one of LANGS. */
export function metaError(meta) {
  if (meta === undefined || meta === null) return null;
  if (typeof meta !== "object" || Array.isArray(meta)) return "the meta must be an object";
  for (const k of Object.keys(meta)) if (k !== "lang") return `an unknown meta key ${JSON.stringify(k).slice(0, 40)}`;
  if (meta.lang !== undefined && !LANGS.includes(meta.lang)) return `lang must be one of ${LANGS.join(", ")}`;
  return null;
}

/**
 * The provider for hub.providers' "kernel": (session) => { run(stream, meta), accept(meta) }.  o: { cmd (argv array,
 * host.json's kernel_cmd; default DEFAULT_CMD), workdir, log(line), spawn, killGroup(pid, signal), clock } (spawn,
 * killGroup and clock are for tests).
 */
export function kernelProvider(o = {}) {
  const cmd = Array.isArray(o.cmd) && o.cmd.length && o.cmd.every((x) => typeof x === "string") ? o.cmd : DEFAULT_CMD;
  const spawn = o.spawn ?? nodeSpawn;
  // (only the child's own group, by its exact pid: never 0 or 1, which would be this process's group or every process)
  const killGroup = o.killGroup ?? ((pid, sig) => { if (Number.isSafeInteger(pid) && pid > 1) { try { process.kill(-pid, sig); } catch {} } });
  const clock = o.clock ?? { setTimeout: (f, ms) => setTimeout(f, ms), clearTimeout: (h) => clearTimeout(h) };
  const log = o.log ?? (() => {});
  const groupMembers = o.groupMembers ?? procGroupMembers;
  const killPid = o.killPid ?? ((pid, sig) => { if (Number.isSafeInteger(pid) && pid > 1 && pid !== process.pid) { try { process.kill(pid, sig); } catch {} } });
  return (_session) => ({
    accept(meta) {
      return metaError(meta) === null ? true : "forbidden";
    },
    async run(stream, _meta) {
      const args = [...cmd.slice(1), "--gateway-fd", "3", ...(o.workdir ? ["--dir", o.workdir] : [])];
      let child;
      try {
        // (o.env: host.json kernel_env over this process's environment, e.g. SAGEBRUSH_ENGINE=native with the addon's path
        //  and sha256, so the engine is the native one or the start fails: no silent WebAssembly)
        child = spawn(cmd[0], args, { stdio: ["ignore", "pipe", "pipe", "pipe"], detached: true, cwd: o.workdir, ...(o.env ? { env: { ...process.env, ...o.env } } : {}) });
      } catch (e) {
        stream.close("error", `the kernel could not start: ${String(e?.message ?? e).slice(0, 160)}`);
        return;
      }
      const io = child.stdio[3];
      let ended = false, closedStream = false, logged = 0, dropped = false, termTimer = null, killTimer = null;
      const tag = `kernel ${stream.id ?? ""} (pid ${child.pid ?? "?"})`;
      const logOut = (name) => (chunk) => {
        if (dropped) return;
        const s = String(chunk);
        if (logged + s.length > LOG_BYTES) {
          dropped = true;
          log(`${tag} ${name}: ${s.slice(0, Math.max(0, LOG_BYTES - logged))}`);
          log(`${tag}: output past ${LOG_BYTES} bytes dropped`);
          return;
        }
        logged += s.length;
        log(`${tag} ${name}: ${s.replace(/\n$/, "")}`);
      };
      child.stdout?.on("data", logOut("stdout"));
      child.stderr?.on("data", logOut("stderr"));
      const close = (reason, detail) => {
        if (closedStream) return;
        closedStream = true;
        try { stream.close(reason, detail); } catch {}
      };
      // (the end: input closed, then the group terminated, then killed; each at most once)
      // (a group signal only while the child is unreaped: its pid, so its group id, can't have been reused then)
      const unreaped = () => child.exitCode === null && child.signalCode === null;
      const finish = () => {
        if (ended) return;
        ended = true;
        try { io.end(); } catch {}
        termTimer = clock.setTimeout(() => {
          if (unreaped()) killGroup(child.pid, "SIGTERM");
          killTimer = clock.setTimeout(() => { if (unreaped()) killGroup(child.pid, "SIGKILL"); }, KILL_MS);
        }, TERM_MS);
      };
      const exited = new Promise((res) => child.on("exit", (code, signal) => res({ code, signal })));
      child.on("error", (e) => { log(`${tag}: ${String(e?.message ?? e).slice(0, 200)}`); close("error", "the kernel could not start"); finish(); });
      io.on("error", () => {}); // (a write after the child ended: its exit says so)

      // child -> stream: one message per line, taken one at a time; the {close} line ends the stream
      let buf = "", pumping = false, ioDone = false;
      const lines = [];
      let resolveDrained;
      const drained = new Promise((r) => (resolveDrained = r)); // (fd 3 at its end and every line handled)
      const pump = async () => {
        if (pumping) return;
        pumping = true;
        while (lines.length && !closedStream) {
          const line = lines.shift();
          let m = null;
          if (line.startsWith('{"close":')) { try { m = JSON.parse(line); } catch {} }
          if (m && typeof m.close === "number" && Object.keys(m).every((k) => k === "close" || k === "reason")) {
            const reason = typeof m.reason === "string" ? m.reason.slice(0, 120) : "";
            close(m.close === 1000 ? "done" : "error", m.close === 1000 ? undefined : `${m.close} ${reason}`.trim());
            finish();
            break;
          }
          const bytes = enc.encode(line);
          if (bytes.length > FRAME) { close("error", "the kernel sent a message over the frame bound"); finish(); break; }
          try { await stream.send(bytes); } catch { close("error", "the page's stream ended"); finish(); break; }
        }
        pumping = false;
        if (closedStream) lines.length = 0;
        if (!lines.length) { if (ioDone) resolveDrained(); else io.resume(); }
      };
      io.setEncoding("utf8");
      io.on("data", (chunk) => {
        if (closedStream) return;
        buf += chunk;
        let i;
        while ((i = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 1);
          if (line) lines.push(line);
        }
        if (Buffer.byteLength(buf) > FRAME) { close("error", "the kernel sent a message over the frame bound"); finish(); }
        // (nothing more is read until these are taken: fd 3 goes at the stream's credit pace)
        if (lines.length) { io.pause(); pump(); }
      });
      const ioEnd = () => { if (ioDone) return; ioDone = true; if (!pumping && !lines.length) resolveDrained(); };
      io.on("end", ioEnd);
      io.on("close", ioEnd);
      // (the end is decided once the child is gone AND its fd 3 is read to the end: a close line still waiting for
      // credit is the child's word, not "exited")
      // (fd 3 normally ends with the child; if something it left holds it open, TERM_MS after the exit is the end)
      const settled = Promise.all([exited, Promise.race([drained, exited.then(() => new Promise((r) => clock.setTimeout(r, TERM_MS)))])]);
      settled.then(([{ code, signal }]) => {
        close("error", `the kernel exited (${signal ?? code})`);
        clock.clearTimeout(termTimer);
        clock.clearTimeout(killTimer);
      });
      // (after the reap, what it started and left in its group goes too, each by its exact pid, read from /proc: a
      // process whose group id is the child's pid is in that group, and that id can't be reused while it has members)
      exited.then(() => {
        for (const pid of groupMembers(child.pid)) killPid(pid, "SIGKILL");
      });

      // stream -> child: each message one line on fd 3
      try {
        for await (const msg of stream) {
          if (ended) break;
          const bytes = msg instanceof Uint8Array ? msg : enc.encode(String(msg));
          if (bytes.length > FRAME) { close("error", `a kernel message is at most ${FRAME} bytes`); break; }
          if (bytes.includes(10)) { close("error", "a kernel message is one JSON message, with no newline"); break; }
          io.write(bytes);
          io.write("\n");
        }
      } catch {}
      finish();
      await settled;
    },
  });
}
