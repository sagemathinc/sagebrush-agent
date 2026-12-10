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
//   - the page's close or abort: the helper's input (fd 5) ends, so it runs the tree rule on the terminal's session
//     (SIGHUP, then SIGTERM, then SIGKILL); the provider's group SIGTERM at TERM_MS and SIGKILL after KILL_MS back it up,
//     and also reach the PTY's own session (Bun's PTY child is a session leader, outside the leader's group), whose
//     id the helper tells the provider in an INFO frame; once the leader is gone, what is left of that session is
//     SIGKILLed;
//   - fd 3 carries only the helper's frames out and fd 5 only the page's input in, so input after the helper is
//     gone never breaks the output still to be read (the exit frame among it); a failed spawn (kernel_workdir
//     missing: "error" and "close", no "exit") ends the run, never holds a slot;
//   - output goes at the stream's credit: the helper's frames are read only while the stream takes them; past
//     terminal-helper.mjs's HOLD_MAX of backlog the helper stops reading the terminal, so the command's writes block
//     until the page catches up: output is never dropped.
// host.json: terminal_cmd (argv; default the login shell from passwd, else /bin/bash -l), terminal_bun (path; default
// bun on PATH, absolute entries only), the cwd kernel_workdir.  A missing bun or shell is refused in words, before
// anything starts; the helper's stderr reaches the host log up to LOG_BYTES in all, then one notice.
import { spawn as nodeSpawn } from "node:child_process";
import { accessSync, constants, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { LEADER, LOG_BYTES, leaderSleep, findOnPath, TERM_MS, KILL_MS, groupEnded, trackLeader } from "./kernel-provider.mjs";
import { sessionPids, SPAWN_VAR } from "./terminal-helper.mjs";

export const IN_MAX = 64 * 1024;
export const CTRL_MAX = 256; // (a control is one small JSON object: a larger one, even valid, is a protocol error)
// (at most this many terminals open at once per host session: dispatch.mjs's MATRIX note; a fifth is refused "limit")
export const PER_SESSION = 4;
export const OUT_MAX = 64 * 1024;
export const HELPER = join(dirname(fileURLToPath(import.meta.url)), "terminal-helper.mjs");
const DATA = 0, CTRL = 1, INFO = 2; // (INFO: the helper's own word to the provider, never forwarded)

const isExecutable = (f) => { try { accessSync(f, constants.X_OK); return statSync(f).isFile(); } catch { return false; } };

/** The fields of /proc/<pid>/stat after the command name, or null. */
function statOf(pid, proc = "/proc") {
  try { const t = readFileSync(`${proc}/${pid}/stat`, "utf8"); return t.slice(t.lastIndexOf(")") + 2).split(" "); } catch { return null; }
}
/**
 * Whether `sid` is the PTY session the helper in group `pgid` started: a session leader (its session id is its pid)
 * whose parent is in that group (the helper is). The provider trusts the helper's INFO frame only this far, so a
 * process outside this terminal is never signalled. (Only the helper writes fd 3: the PTY's shell holds no fd but
 * its terminal's.)
 */
export function trustedSid(sid, pgid, proc = "/proc") {
  if (!Number.isSafeInteger(sid) || sid <= 1 || !Number.isSafeInteger(pgid) || pgid <= 1) return false;
  const st = statOf(sid, proc);
  if (!st || Number(st[3]) !== sid) return false; // (field 6, session: it leads its own)
  const parent = statOf(Number(st[1]), proc); // (field 4, ppid)
  return !!parent && Number(parent[2]) === pgid; // (field 5, the parent's process group)
}

/** Every process of the PTY's session: its group, then each member, by /proc (only while one is left). */
export function killSessionDefault(sid, sig) {
  if (!Number.isSafeInteger(sid) || sid <= 1) return;
  const pids = sessionPids(sid);
  if (!pids.length) return;
  try { process.kill(-sid, sig); } catch {}
  for (const p of pids) { try { process.kill(p, sig); } catch {} }
}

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
  // (host.json terminals_max: terminals a page session may hold at once; the module's PER_SESSION when none is given)
  const perSession = Number.isSafeInteger(o.perSession) && o.perSession > 0 ? o.perSession : PER_SESSION;
  const spawn = o.spawn ?? nodeSpawn;
  const killSession = o.killSession ?? killSessionDefault;
  const killGroup = o.killGroup ?? ((pgid, sig) => { if (Number.isSafeInteger(pgid) && pgid > 1) { try { process.kill(-pgid, sig); } catch {} } });
  const log = o.log ?? (() => {});
  // (open terminals per host session, counted from run's start to its end; accept refuses the fifth, and run checks
  //  again, since two opens can pass accept before either runs)
  const open = new WeakMap();
  const count = (sess) => (sess && typeof sess === "object" ? open.get(sess) ?? 0 : 0);
  const provide = (session) => ({
    accept(meta) {
      if (!(meta === undefined || meta === null || (typeof meta === "object" && !Array.isArray(meta) && Object.keys(meta).length === 0))) return "forbidden";
      return count(session) >= perSession ? "limit" : true;
    },
    async run(stream, meta) {
      const keyed = session && typeof session === "object";
      if (count(session) >= perSession) { stream.close("error", "limit"); return; }
      if (keyed) open.set(session, count(session) + 1);
      try { await runOne(stream, meta); } finally { if (keyed) open.set(session, Math.max(0, count(session) - 1)); }
    },
  });
  provide.perSession = perSession; // (the cap in force, read only: host.json's terminals_max, else PER_SESSION)
  return provide;
  async function runOne(stream, _meta) {
      // (refused in words, before anything starts: no bun, a terminal_bun or a shell that isn't an executable file)
      const cmd = Array.isArray(o.cmd) && o.cmd.length && o.cmd.every((x) => typeof x === "string") ? o.cmd : loginShell();
      // (a bare name is looked up on the PATH the shell will have (host.json's env), then the host's own, and started
      //  by its absolute path: found is what runs, whichever PATH the configured env gives it)
      const shell = cmd[0].startsWith("/") ? (isExecutable(cmd[0]) ? cmd[0] : null) : (typeof o.env?.PATH === "string" && findOnPath(cmd[0], o.env.PATH)) || findOnPath(cmd[0]);
      if (!shell) { stream.close("error", `no terminal: ${String(cmd[0]).slice(0, 80)} is not an executable file`); return; }
      const given = typeof o.bun === "string" && o.bun.startsWith("/");
      if (given && !isExecutable(o.bun)) { stream.close("error", "no terminal: terminal_bun in host.json is not an executable file"); return; }
      const bun = given ? o.bun : findOnPath("bun");
      if (!bun) { stream.close("error", "no terminal: set terminal_bun in host.json (no bun on PATH)"); return; }
      const sleepBin = leaderSleep();
      if (!sleepBin) { stream.close("error", "the terminal can't start: no /bin/sleep or /usr/bin/sleep"); return; }
      let leader;
      try {
        // (fd 3 the helper's frames out, fd 4 the leader's exit status, fd 5 the page's input in: input has its own
        //  pipe, so a write after the helper is gone never touches the output still to be read)
        // (host.json's env is the SHELL's alone: the leader and the bun helper run in the host's own environment, so
        //  nothing configured (BUN_OPTIONS, S, ...) changes how they run. It reaches the helper as one reserved variable,
        //  SPAWN_VAR, with the command's own argv[0] (the shell is started by its resolved path, $0 as configured); the
        //  helper takes it out and lays the configured env over the host's for the shell)
        const env = { ...process.env, [SPAWN_VAR]: JSON.stringify({ env: o.env ?? null, argv0: cmd[0] }) };
        leader = spawn("/bin/sh", ["-c", LEADER, "sb-terminal-leader", sleepBin, bun, HELPER, shell, ...cmd.slice(1)],
          { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe", "pipe"], detached: true, cwd: o.workdir, env });
      } catch (e) {
        stream.close("error", `the terminal could not start: ${String(e?.message ?? e).slice(0, 160)}`);
        return;
      }
      const pgid = leader.pid, io = leader.stdio[3], inp = leader.stdio[5];
      let closed = false, ended = false, leaderGone = false, termTimer = null, killTimer = null, exitInfo = null, sid = null;
      let wakeInput = null, resolveGone;
      const gone = new Promise((r) => (resolveGone = r));
      // (o.leaders: the host's set of engine leaders still alive, which its drain waits on before exiting)
      if (o.leaders) trackLeader(o.leaders, gone.then(() => groupEnded(pgid)), pgid);
      const close = (reason, detail) => { if (closed) return; closed = true; try { stream.close(reason, detail); } catch {} };
      const signalGroup = (sig) => {
        if (!leaderGone && Number.isSafeInteger(pgid)) killGroup(pgid, sig);
        // (the PTY's own session: Bun's PTY child is a session leader, outside the leader's group)
        if (sid !== null) killSession(sid, sig);
      };
      const markGone = () => { leaderGone = true; resolveGone(); wakeInput?.(); };
      leader.on("exit", markGone);
      // (a spawn that fails after the call, e.g. kernel_workdir missing: "error" and "close", never "exit")
      leader.on("error", (e) => { log(`terminal: ${String(e?.message ?? e).slice(0, 200)}`); close("error", "the terminal could not start"); markGone(); });
      leader.on("close", markGone);
      // (the host log: at most LOG_BYTES of the helper's stderr in all, then one notice)
      let logged = 0;
      leader.stderr?.on("data", (d) => {
        if (logged >= LOG_BYTES) return;
        const t = String(d).slice(0, LOG_BYTES - logged);
        logged += t.length;
        log(`terminal ${stream.id ?? ""}: ${t.replace(/\n$/, "")}`);
        if (logged >= LOG_BYTES) log(`terminal ${stream.id ?? ""}: stderr past ${LOG_BYTES} characters dropped`);
      });
      io?.on("error", () => {});
      inp?.on("error", () => {});
      inp?.on("close", () => wakeInput?.());
      const finish = () => {
        if (ended) return;
        ended = true;
        try { inp?.end(); } catch {}
        wakeInput?.();
        termTimer = setTimeout(() => { signalGroup("SIGTERM"); killTimer = setTimeout(() => signalGroup("SIGKILL"), KILL_MS); }, TERM_MS);
      };
      // (the page's close or cancel ends the terminal even while an input write waits on a full fd 5: finish wakes it)
      stream.closed?.then?.(finish, finish);
      // helper -> page: frames read one at a time, at the stream's credit
      let buf = Buffer.alloc(0), pumping = false, ioDone = false;
      const pump = async () => {
        if (pumping) return;
        pumping = true;
        while (buf.length >= 5 && !closed) {
          const tag = buf[0], len = buf.readUInt32BE(1);
          if ((tag !== DATA && tag !== CTRL && tag !== INFO) || len > OUT_MAX) { log("terminal: a bad frame from the helper"); close("error", "the terminal helper failed"); finish(); break; }
          if (buf.length < 5 + len) break;
          const body = buf.subarray(5, 5 + len);
          buf = buf.subarray(5 + len);
          if (tag === INFO) {
            // (the helper's own word, never the page's: the PTY session's id, for the end's signals)
            //  (once, and only a sid that is this terminal's: trustedSid)
            try { const x = JSON.parse(body.toString("utf8")); if (sid === null && trustedSid(x?.sid, pgid)) sid = x.sid; } catch {}
            continue;
          }
          const msg = Buffer.concat([Buffer.from([tag]), body]);
          if (tag === CTRL) { try { exitInfo = JSON.parse(body.toString("utf8")); } catch {} }
          try { await stream.send(new Uint8Array(msg)); } catch { close("cancel"); finish(); break; }
          if (exitInfo) { close("done", `exited ${exitInfo.signal ?? exitInfo.code}`); finish(); break; }
        }
        pumping = false;
        if (closed) return;
        // (fd 3 has ended and every whole frame is through: what's left, if anything, is a frame the helper never finished)
        if (ioDone) { close("error", "the terminal ended without an exit"); finish(); return; }
        io?.resume();
      };
      io?.on("data", (chunk) => {
        if (closed) return;
        buf = Buffer.concat([buf, chunk]);
        io.pause();
        pump();
      });
      // (fd 3's end with frames still waiting for credit: they're delivered first, the exit control among them)
      const ioEnd = () => { if (ioDone) return; ioDone = true; if (!pumping) pump(); };
      io?.on("end", ioEnd);
      io?.on("close", ioEnd);
      // page -> helper: each message one frame on fd 5; the next only once fd 5 has room (or the terminal is gone)
      const writeIn = async (b) => {
        if (!inp || inp.destroyed || inp.writableEnded || leaderGone || ended) return;
        if (inp.write(b)) return;
        await new Promise((r) => {
          const go = () => { inp.off("drain", go); wakeInput = null; r(); };
          wakeInput = go;
          inp.on("drain", go);
        });
      };
      try {
        for await (const raw of stream) {
          if (ended || closed) continue;
          const m = raw instanceof Uint8Array ? raw : new TextEncoder().encode(String(raw));
          if (m.length < 1) { close("error", "protocol"); finish(); continue; }
          const body = m.subarray(1);
          if (m[0] === DATA && body.length <= IN_MAX) await writeIn(frame(DATA, body));
          else if (m[0] === CTRL && body.length <= CTRL_MAX && parseControl(body)) await writeIn(frame(CTRL, body));
          else { close("error", "protocol"); finish(); }
        }
      } catch {}
      finish();
      await gone;
      clearTimeout(termTimer); clearTimeout(killTimer);
      // (the leader is gone, by the group's SIGKILL or on its own: what the PTY session left gets the same end now)
      if (sid !== null) { killSession(sid, "SIGKILL"); }
  }
}
