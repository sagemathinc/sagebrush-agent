// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404): the agent host's terminal, for the GPU pods (ruling
// Dec 2 2026: pods run the agent host for notebook, terminal and files; one person per pod, always).
//
// The provider for hub.providers' "terminal" (host scope, past dispatch's decideOpen): one stream is one terminal, run
// by one bun helper (terminal-helper.mjs) under the kernel provider's LEADER, so the helper and anything it leaves in
// its group end with one killpg.  The contract with the page (web/notebook's terminal channel adapter):
//   - every stream message begins with a tag byte: 0x00 + raw bytes is data (page -> host: input; host -> page:
//     output, at most OUT_MAX bytes a message); 0x01 + UTF-8 JSON is control: page -> host {"t":"resize","cols","rows"}
//     (each 1..1000), host -> page, last, {"t":"exit","code":n|null,"signal":"SIGx"|null};
//   - any other tag, a data message over IN_MAX, or a control that isn't exactly that shape: close "error", "protocol";
//   - the command's exit: the exit control, then close "done", "exited <code or signal>";
//   - the page's close or abort: the helper's fd 3 ends, so it runs the tree rule on the terminal's session (SIGHUP,
//     then SIGTERM, then SIGKILL); the provider's group SIGTERM at TERM_MS and SIGKILL after KILL_MS back it up;
//   - output goes at the stream's credit: the helper's frames are read only while the stream takes them; past
//     terminal-helper.mjs's HOLD_MAX of backlog the helper drops output and says so once ("[output dropped ...]").
// host.json: terminal_cmd (argv; default the login shell from passwd, else /bin/bash -l), terminal_bun (path; default
// bun on PATH, absolute entries only), the cwd kernel_workdir.  A missing bun or shell is refused in words.
import { spawn as nodeSpawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { LEADER, leaderSleep, findOnPath, TERM_MS, KILL_MS } from "./kernel-provider.mjs";

export const IN_MAX = 64 * 1024;
// (at most this many terminals open at once per host session: dispatch.mjs's MATRIX note; a fifth is refused "limit")
export const PER_SESSION = 4;
export const OUT_MAX = 64 * 1024;
export const HELPER = join(dirname(fileURLToPath(import.meta.url)), "terminal-helper.mjs");
const DATA = 0, CTRL = 1;

/** The login shell of `uid` from /etc/passwd, as argv for a login shell; else /bin/bash -l. */
export function loginShell(uid = process.getuid?.(), passwd = "/etc/passwd") {
  try {
    for (const line of readFileSync(passwd, "utf8").split("\n")) {
      const f = line.split(":");
      if (f.length >= 7 && Number(f[2]) === uid && f[6].startsWith("/")) return [f[6], "-l"];
    }
  } catch {}
  return ["/bin/bash", "-l"];
}

/** A page -> host control is exactly {t:"resize", cols, rows}, each an integer 1..1000; anything else is null. */
export function parseControl(bytes) {
  let m;
  try { m = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); } catch { return null; }
  if (!m || typeof m !== "object" || Array.isArray(m)) return null;
  const keys = Object.keys(m).sort().join(",");
  const ok = (n) => Number.isInteger(n) && n >= 1 && n <= 1000;
  return keys === "cols,rows,t" && m.t === "resize" && ok(m.cols) && ok(m.rows) ? m : null;
}

function frame(tag, payload) {
  const b = Buffer.allocUnsafe(5 + payload.length);
  b[0] = tag;
  b.writeUInt32BE(payload.length, 1);
  Buffer.from(payload.buffer, payload.byteOffset, payload.length).copy(b, 5);
  return b;
}

/**
 * The provider: (session) => { run(stream, meta), accept(meta) }.  o: { cmd (host.json terminal_cmd), bun
 * (terminal_bun), workdir (kernel_workdir), env, log, spawn, killGroup } (spawn and killGroup are for tests).
 */
export function terminalProvider(o = {}) {
  const spawn = o.spawn ?? nodeSpawn;
  const killGroup = o.killGroup ?? ((pgid, sig) => { if (Number.isSafeInteger(pgid) && pgid > 1) { try { process.kill(-pgid, sig); } catch {} } });
  const log = o.log ?? (() => {});
  // (open terminals per host session, counted from run's start to its end; accept refuses the fifth, and run checks
  //  again, since two opens can pass accept before either runs)
  const open = new WeakMap();
  const count = (sess) => (sess && typeof sess === "object" ? open.get(sess) ?? 0 : 0);
  return (session) => ({
    accept(meta) {
      if (!(meta === undefined || meta === null || (typeof meta === "object" && !Array.isArray(meta) && Object.keys(meta).length === 0))) return "forbidden";
      return count(session) >= PER_SESSION ? "limit" : true;
    },
    async run(stream, meta) {
      const keyed = session && typeof session === "object";
      if (count(session) >= PER_SESSION) { stream.close("error", "limit"); return; }
      if (keyed) open.set(session, count(session) + 1);
      try { await runOne(stream, meta); } finally { if (keyed) open.set(session, Math.max(0, count(session) - 1)); }
    },
  });
  async function runOne(stream, _meta) {
      const bun = typeof o.bun === "string" && o.bun.startsWith("/") ? o.bun : findOnPath("bun");
      if (!bun) { stream.close("error", "no terminal: set terminal_bun in host.json (no bun on PATH)"); return; }
      const cmd = Array.isArray(o.cmd) && o.cmd.length && o.cmd.every((x) => typeof x === "string") ? o.cmd : loginShell();
      const sleepBin = leaderSleep();
      if (!sleepBin) { stream.close("error", "the terminal can't start: no /bin/sleep or /usr/bin/sleep"); return; }
      let leader;
      try {
        leader = spawn("/bin/sh", ["-c", LEADER, "sb-terminal-leader", sleepBin, bun, HELPER, ...cmd],
          { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"], detached: true, cwd: o.workdir, ...(o.env ? { env: { ...process.env, ...o.env } } : {}) });
      } catch (e) {
        stream.close("error", `the terminal could not start: ${String(e?.message ?? e).slice(0, 160)}`);
        return;
      }
      const pgid = leader.pid, io = leader.stdio[3];
      let closed = false, ended = false, leaderGone = false, termTimer = null, killTimer = null, exitInfo = null;
      const close = (reason, detail) => { if (closed) return; closed = true; try { stream.close(reason, detail); } catch {} };
      const signalGroup = (sig) => { if (!leaderGone) killGroup(pgid, sig); };
      leader.on("exit", () => { leaderGone = true; clearTimeout(termTimer); clearTimeout(killTimer); });
      leader.on("error", (e) => { log(`terminal: ${String(e?.message ?? e).slice(0, 200)}`); close("error", "the terminal could not start"); });
      leader.stderr?.on("data", (d) => log(`terminal ${stream.id ?? ""}: ${String(d).slice(0, 400).replace(/\n$/, "")}`));
      io?.on("error", () => {});
      const finish = () => {
        if (ended) return;
        ended = true;
        try { io?.end(); } catch {}
        termTimer = setTimeout(() => { signalGroup("SIGTERM"); killTimer = setTimeout(() => signalGroup("SIGKILL"), KILL_MS); }, TERM_MS);
      };
      // helper -> page: frames read one at a time, at the stream's credit
      let buf = Buffer.alloc(0), pumping = false;
      const pump = async () => {
        if (pumping) return;
        pumping = true;
        while (buf.length >= 5 && !closed) {
          const tag = buf[0], len = buf.readUInt32BE(1);
          if ((tag !== DATA && tag !== CTRL) || len > OUT_MAX) { log("terminal: a bad frame from the helper"); close("error", "the terminal helper failed"); finish(); break; }
          if (buf.length < 5 + len) break;
          const body = buf.subarray(5, 5 + len);
          buf = buf.subarray(5 + len);
          const msg = Buffer.concat([Buffer.from([tag]), body]);
          if (tag === CTRL) { try { exitInfo = JSON.parse(body.toString("utf8")); } catch {} }
          try { await stream.send(new Uint8Array(msg)); } catch { close("cancel"); finish(); break; }
          if (exitInfo) { close("done", `exited ${exitInfo.signal ?? exitInfo.code}`); finish(); break; }
        }
        pumping = false;
        if (closed) return;
        if (ioDone && buf.length < 5) { close("error", "the terminal ended without an exit"); finish(); return; }
        io?.resume();
      };
      io?.on("data", (chunk) => {
        if (closed) return;
        buf = Buffer.concat([buf, chunk]);
        io.pause();
        pump();
      });
      // (fd 3's end with frames still waiting for credit: they're delivered first, the exit control among them)
      let ioDone = false;
      const ioEnd = () => { ioDone = true; if (!pumping) pump(); };
      io?.on("end", ioEnd);
      // page -> helper
      try {
        for await (const raw of stream) {
          if (ended || closed) continue;
          const m = raw instanceof Uint8Array ? raw : new TextEncoder().encode(String(raw));
          if (m.length < 1) { close("error", "protocol"); finish(); continue; }
          const body = m.subarray(1);
          if (m[0] === DATA && body.length <= IN_MAX) {
            if (!io.write(frame(DATA, body))) await new Promise((r) => { io.once("drain", r); io.once("close", r); });
          } else if (m[0] === CTRL && parseControl(body)) {
            io.write(frame(CTRL, body));
          } else { close("error", "protocol"); finish(); }
        }
      } catch {}
      finish();
      await new Promise((r) => (leaderGone ? r() : leader.once("exit", r)));
  }
}
