// The runner child's supervisor (remote engine over the host channel d2, R1 and R5; PR #7b): the host starts
// `sagebrush remote --relay-fd 3` and is its relay (remote-relay.mjs) over one inherited socket, framed by
// remote-frame.mjs. No port, no path, no runner key: nothing another process can reach.
//
// - The socket: spawn's stdio[3] = "pipe" (so the fd is 3, as #7a requires: 3 or above). On POSIX, libuv makes every stdio "pipe" with socketpair(AF_UNIX,
//   SOCK_STREAM) (verified on Linux, Node 26: the child's fd 3 is family AF_UNIX, type SOCK_STREAM, connected); the
//   host's end is close-on-exec (libuv), so only this child inherits the other end. stdin is /dev/null; stdout and
//   stderr are the daemon's (its log). The child is asked (R1, #7a) to refuse an fd 3 that isn't a connected stream
//   socket and to close every other inherited fd at start.
// - The environment: a scrubbed copy of the daemon's (scrubEnv: no *KEY*, *TOKEN*, *SECRET*, *PASSWORD*, *CREDENTIAL*,
//   SB_FLEET_*, SB_LEASE_*), the same uid.
// - Its life is the daemon's: same process group (detached: false); SIGKILLed on the daemon's exit; on Linux, when
//   util-linux's setpriv is there, started under `setpriv --pdeathsig SIGKILL`, so a daemon killed outright takes it
//   too. stop() (the drain, SIGTERM) sends SIGTERM, then SIGKILL after graceMs.
// - The child ends when its fd closes (exit 0; 3 when revoked; 2 for a refused fd or option, #7a). Whatever its exit,
//   it's started again after 1, 2, 4 ... 60 s (a run of STABLE_MS or more resets the backoff); a leg the relay ends (a
//   protocol violation, a dead leg) closes the fd and SIGTERMs the child, which then restarts the same way.
// - The invocation is exactly `sagebrush remote --relay-fd 3`: #7a refuses every other option on this path.
//
// Three-client rule (claude, codex, opencode): n/a, the kernel and terminal path involves no agent runtime.

import { spawn } from "node:child_process";
import fs from "node:fs";
import { FRAME_MAX, FrameDecoder, encodeFrame } from "./remote-frame.mjs";

export const RUNNER_COMMAND = "sagebrush";
export const RUNNER_ARGS = Object.freeze(["remote", "--relay-fd", "3"]);
export const BACKOFF = Object.freeze({ minMs: 1000, maxMs: 60_000 });
export const STABLE_MS = 60_000; // (relay.py's stableMs: a run this long resets the backoff)
export const SETPRIV = "/usr/bin/setpriv";
const SCRUB = /KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL/i;
const SCRUB_PREFIX = /^SB_(FLEET|LEASE)_/;

/** A copy of `env` without the host's credentials (R5). */
export function scrubEnv(env = process.env) {
  const out = {};
  for (const [k, v] of Object.entries(env)) if (!SCRUB.test(k) && !SCRUB_PREFIX.test(k) && typeof v === "string") out[k] = v;
  return out;
}

/** The backoff before start number `n` after a failure (n = 1, 2, ...): 1, 2, 4 ... 60 s. */
export const backoffMs = (n) => Math.min(BACKOFF.maxMs, BACKOFF.minMs * 2 ** Math.max(0, Math.min(n - 1, 16)));

/** [file, args] for the child: the command, under setpriv --pdeathsig SIGKILL when `pdeathsig`. */
export function runnerArgv({ command = RUNNER_COMMAND, args = RUNNER_ARGS, pdeathsig = false } = {}) {
  return pdeathsig ? [SETPRIV, ["--pdeathsig", "SIGKILL", "--", command, ...args]] : [command, [...args]];
}

const hasSetpriv = () => {
  if (process.platform !== "linux") return false;
  try { fs.accessSync(SETPRIV, fs.constants.X_OK); return true; } catch { return false; }
};

/**
 * The supervisor. o: { relay (HostRelay), command, args, env (scrubbed here), spawnFn = spawn, pdeathsig ("auto": on
 * Linux with setpriv), graceMs = 5000, setTimer/clearTimer, now, log(event), maxFrame }. start(), stop() (resolves
 * when the child is gone), child (the live ChildProcess or null), starts (how many so far).
 */
export class RunnerSupervisor {
  constructor(o) {
    this.relay = o.relay;
    this.command = o.command ?? RUNNER_COMMAND;
    this.args = o.args ?? RUNNER_ARGS;
    this.env = scrubEnv(o.env ?? process.env);
    this.spawnFn = o.spawnFn ?? spawn;
    this.pdeathsig = (o.pdeathsig ?? "auto") === "auto" ? hasSetpriv() : o.pdeathsig === true;
    this.graceMs = o.graceMs ?? 5000;
    this.setTimer = o.setTimer ?? ((fn, ms) => { const t = setTimeout(fn, ms); t.unref?.(); return t; });
    this.clearTimer = o.clearTimer ?? clearTimeout;
    this.now = o.now ?? Date.now;
    this.log = o.log ?? (() => {});
    this.maxFrame = o.maxFrame ?? FRAME_MAX;
    this.child = null;
    this.stopped = false;
    this.failures = 0;
    this.starts = 0;
    this.timer = null;
    this.onExit = () => { try { this.child?.kill("SIGKILL"); } catch { /* (gone) */ } };
  }

  start() {
    this.stopped = false;
    // (one exit hook, however often start() is called; stop() removes it)
    if (!this.exitHooked) { process.on("exit", this.onExit); this.exitHooked = true; }
    if (this.child || this.timer) return; // (already running, or its restart already scheduled)
    this.spawnOne();
  }

  spawnOne() {
    if (this.stopped) return;
    this.timer = null;
    const [file, args] = runnerArgv({ command: this.command, args: this.args, pdeathsig: this.pdeathsig });
    let child;
    try {
      child = this.spawnFn(file, args, { stdio: ["ignore", "inherit", "inherit", "pipe"], env: this.env, detached: false });
    } catch (e) {
      this.log({ runner: "spawn_failed", code: e?.code ?? "error" });
      return this.again(this.now());
    }
    this.child = child;
    this.starts++;
    const startedAt = this.now();
    const sock = child.stdio?.[3];
    let leg = null;
    // (binary only where engine pages are served, as the runner's own FdLeg)
    const decoder = new FrameDecoder({ max: this.maxFrame, binary: this.relay.engine === true });
    const kill = () => { try { child.kill("SIGTERM"); } catch { /* (gone) */ } };
    if (sock) {
      leg = this.relay.attachRunner({
        // (a string is a text message, bytes a binary one; the relay's caps keep every message under the frame's)
        send: (msg) => { if (!sock.destroyed) sock.write(encodeFrame(msg, this.maxFrame)); },
        close: (code, reason) => { this.log({ runner: "leg_closed", code, reason }); sock.destroy(); kill(); },
      });
      sock.on("data", (chunk) => {
        let msgs;
        try { msgs = decoder.push(chunk); } catch (e) { leg.fail(e.code ?? 1008, e.message); return; }
        for (const m of msgs) leg.receive(m);
      });
      sock.on("error", () => {});
      sock.on("close", () => leg.gone());
    }
    child.on("error", (e) => { this.log({ runner: "error", code: e?.code ?? "error" }); });
    child.once("exit", (code, signal) => {
      leg?.gone();
      if (this.child === child) this.child = null;
      this.log({ runner: "exit", code, signal });
      this.again(startedAt);
    });
  }

  again(startedAt) {
    if (this.stopped) return;
    this.failures = this.now() - startedAt >= STABLE_MS ? 1 : this.failures + 1;
    const ms = backoffMs(this.failures);
    this.log({ runner: "restart_in", ms });
    this.timer = this.setTimer(() => this.spawnOne(), ms);
  }

  async stop() {
    this.stopped = true;
    process.removeListener("exit", this.onExit);
    this.exitHooked = false;
    if (this.timer) { this.clearTimer(this.timer); this.timer = null; }
    const child = this.child;
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    await new Promise((resolve) => {
      child.once("exit", resolve);
      try { child.kill("SIGTERM"); } catch { resolve(); }
      const t = setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* (gone) */ } }, this.graceMs);
      t.unref?.();
      child.once("exit", () => clearTimeout(t));
    });
  }
}
