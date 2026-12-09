// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404), as terminal-helper.mjs, its one caller.
//
// A pseudo-terminal this process owns, on Linux under Bun (bun:ffi into libc: posix_openpt, grantpt, unlockpt, ptsname,
// ioctl). Unlike Bun.Terminal, it gives the master's file descriptor, so the terminal's output is read with a stream
// that can be PAUSED: while paused nothing is read, the kernel's PTY buffer fills, and the shell's writes block. That is
// real backpressure, with nothing dropped and the person's terminal modes (IXON, raw mode) untouched.
//
// The command runs in its own session with the slave as its controlling terminal: Bun.spawn with `detached` (setsid),
// and a /bin/sh wrapper that opens the slave without O_NOCTTY (a session leader's first terminal open makes it the
// controlling one on Linux) as fds 0, 1 and 2, then execs the command. This process also holds the slave open, so a
// read on the master never fails before the command has opened it; closeSlave() lets the master's reads end (EIO) once
// every process of the session has closed it too.
// (bun:ffi only under Bun: under Node this module still loads, and ptySupported() is false)
const ffi = typeof globalThis.Bun !== "undefined" ? await import("bun:ffi") : null;
import { closeSync, existsSync, openSync, constants as fsConstants } from "node:fs";

const O_RDWR = 0o2;
const O_NOCTTY = 0o400;
const O_CLOEXEC = 0o2000000;
const TIOCSWINSZ = 0x5414;

let libc = null;
function loadLibc() {
  const { dlopen, FFIType } = ffi;
  libc ??= dlopen("libc.so.6", {
    posix_openpt: { args: [FFIType.i32], returns: FFIType.i32 },
    grantpt: { args: [FFIType.i32], returns: FFIType.i32 },
    unlockpt: { args: [FFIType.i32], returns: FFIType.i32 },
    ptsname: { args: [FFIType.i32], returns: FFIType.cstring },
    ioctl: { args: [FFIType.i32, FFIType.u64, FFIType.ptr], returns: FFIType.i32 },
  }).symbols;
  return libc;
}

/** Whether this runtime and platform can own a PTY here (Linux, under Bun). */
export const ptySupported = () => process.platform === "linux" && ffi !== null;

/**
 * A new PTY, `columns` by `rows`: { masterFd, slavePath, slaveFd, resize(columns, rows), closeSlave(), closeMaster() }.
 * Throws when the system has no PTY to give.
 */
export function openPty(columns, rows) {
  const c = loadLibc();
  const masterFd = c.posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
  if (masterFd < 0) throw new Error("no pseudo-terminal: posix_openpt failed");
  if (c.grantpt(masterFd) !== 0 || c.unlockpt(masterFd) !== 0) { closeSync(masterFd); throw new Error("no pseudo-terminal: grantpt or unlockpt failed"); }
  const slavePath = String(c.ptsname(masterFd) ?? "");
  if (!slavePath.startsWith("/dev/")) { closeSync(masterFd); throw new Error("no pseudo-terminal: ptsname failed"); }
  // (held for the PTY's life: see the header; O_NOCTTY, so it never becomes this process's controlling terminal)
  const slaveFd = openSync(slavePath, fsConstants.O_RDWR | fsConstants.O_NOCTTY | O_CLOEXEC);
  const windowSize = new Uint16Array(4); // (struct winsize: rows, columns, then two pixel sizes left 0)
  const resize = (newColumns, newRows) => {
    windowSize[0] = newRows;
    windowSize[1] = newColumns;
    c.ioctl(masterFd, TIOCSWINSZ, ffi.ptr(windowSize));
  };
  resize(columns, rows);
  let slaveOpen = true, masterOpen = true;
  return {
    masterFd, slavePath, slaveFd, resize,
    closeSlave() { if (slaveOpen) { slaveOpen = false; try { closeSync(slaveFd); } catch { /* (closed) */ } } },
    closeMaster() { if (masterOpen) { masterOpen = false; try { closeSync(masterFd); } catch { /* (closed) */ } } },
  };
}

/** The wrapper's script: the slave ($0) as the controlling terminal and fds 0-2, then the command ("$@"). */
export const PTY_WRAPPER = 'exec 0<>"$0" 1>&0 2>&0; exec "$@"';
/** The same, naming the command's argv[0] ($1; bash's `exec -a`), and giving back BASH_ENV, which the wrapper itself
 *  ran without (a bash -c reads $BASH_ENV first: the person's file is for their own shell, not for this wrapper). */
//  (no shell variable of its own: one would reach the command, changed, if the person's environment exports that name)
export const PTY_WRAPPER_NAMED = 'exec 0<>"$0" 1>&0 2>&0; '
  + 'if [ -n "${SB_PTY_BASH_ENV+set}" ]; then export BASH_ENV="$SB_PTY_BASH_ENV"; unset SB_PTY_BASH_ENV; fi; exec -a "$1" "${@:2}"';
const BASH = "/bin/bash";

/**
 * Starts `argv` on the PTY in a new session (Bun.spawn: { cwd, env }; `argv0`, the name the command sees as its $0,
 * where /bin/bash is there to set it). Returns the Bun subprocess; its pid is the session's id (setsid makes it the
 * leader, and the wrapper execs in place).
 */
export function spawnOnPty(pty, argv, { cwd, env, argv0 = null }) {
  const options = { cwd, detached: true, stdio: ["ignore", "ignore", "ignore"] };
  if (typeof argv0 === "string" && argv0 && existsSync(BASH)) {
    const { BASH_ENV: bashEnv, ...rest } = env;
    const wrapperEnv = bashEnv === undefined ? rest : { ...rest, SB_PTY_BASH_ENV: bashEnv };
    return globalThis.Bun.spawn([BASH, "--noprofile", "--norc", "-c", PTY_WRAPPER_NAMED, pty.slavePath, argv0, ...argv], { ...options, env: wrapperEnv });
  }
  return globalThis.Bun.spawn(["/bin/sh", "-c", PTY_WRAPPER, pty.slavePath, ...argv], { ...options, env });
}
