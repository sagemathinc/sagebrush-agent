// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404), as terminal-helper.mjs, its one caller.
//
// A pseudo-terminal this process owns, on Linux under Bun (bun:ffi into libc: posix_openpt, grantpt, unlockpt, ptsname,
// tcgetattr, tcsetattr, ioctl). Unlike Bun.Terminal, it gives the master's file descriptor, so the terminal's output is
// read with a stream that can be PAUSED: while paused nothing is read, the kernel's PTY buffer fills, and the
// command's writes block. That is real backpressure, with nothing dropped.
//
// The terminal is set up as Bun.Terminal sets one up (TERMINAL_MODES: the kernel's defaults plus IUTF8, IXANY,
// IMAXBEL, BRKINT and HUPCL), so a program sees the same modes it did before. The command runs in its own session with
// the slave as its controlling terminal through pty-exec.mjs: the session's leader, started with an empty environment,
// takes the terminal and then execve()s the command with exactly its configured argv[0], arguments and environment, so
// no shell or wrapper ever sees or changes them. This process also holds the slave open (O_NOCTTY), so a read on the
// master never fails before the command has opened it; closeSlave() lets the master's reads end (EIO) once every
// process of the session has closed it too. Every descriptor here is O_CLOEXEC: none reaches the command.
import { accessSync, closeSync, openSync, constants as fsConstants } from "node:fs";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";

// (bun:ffi only under Bun: under Node this module still loads, and ptySupported() is false)
const ffi = typeof globalThis.Bun !== "undefined" ? await import("bun:ffi") : null;

const O_RDWR = 0o2;
const O_NOCTTY = 0o400;
const O_CLOEXEC = 0o2000000;
const TIOCSWINSZ = 0x5414;
const TCSANOW = 0;
/** struct termios on Linux (glibc): c_iflag, c_oflag, c_cflag, c_lflag (4 bytes each), c_line, c_cc[32], speeds. */
const TERMIOS_BYTES = 60;
/** What Bun.Terminal (1.4.5) sets over the kernel's defaults, measured: input BRKINT | IXANY | IMAXBEL | IUTF8, control
 *  HUPCL. (IUTF8: a Backspace erases a whole UTF-8 character in a canonical read; IXANY: any key resumes after Ctrl-S.) */
export const TERMINAL_MODES = Object.freeze({ inputAdd: 0o2 | 0o4000 | 0o20000 | 0o40000, controlAdd: 0o2000 });

let libc = null;
function loadLibc() {
  const { dlopen, FFIType } = ffi;
  libc ??= dlopen("libc.so.6", {
    posix_openpt: { args: [FFIType.i32], returns: FFIType.i32 },
    grantpt: { args: [FFIType.i32], returns: FFIType.i32 },
    unlockpt: { args: [FFIType.i32], returns: FFIType.i32 },
    ptsname: { args: [FFIType.i32], returns: FFIType.cstring },
    ioctl: { args: [FFIType.i32, FFIType.u64, FFIType.ptr], returns: FFIType.i32 },
    tcgetattr: { args: [FFIType.i32, FFIType.ptr], returns: FFIType.i32 },
    tcsetattr: { args: [FFIType.i32, FFIType.i32, FFIType.ptr], returns: FFIType.i32 },
  }).symbols;
  return libc;
}

/** Whether this runtime and platform can own a PTY here (Linux, under Bun). */
export const ptySupported = () => process.platform === "linux" && ffi !== null;

/**
 * A new PTY, `columns` by `rows`, in Bun.Terminal's modes: { masterFd, slavePath, slaveFd, resize(columns, rows),
 * closeSlave(), closeMaster() }. Throws when the system has no PTY to give; nothing is left open then. (`openSlave`:
 * for tests, the slave's open.)
 */
export function openPty(columns, rows, { openSlave = openSync } = {}) {
  const c = loadLibc();
  const masterFd = c.posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
  if (masterFd < 0) throw new Error("no pseudo-terminal: posix_openpt failed");
  let slaveFd = -1;
  try {
    if (c.grantpt(masterFd) !== 0 || c.unlockpt(masterFd) !== 0) throw new Error("no pseudo-terminal: grantpt or unlockpt failed");
    const slavePath = String(c.ptsname(masterFd) ?? "");
    if (!slavePath.startsWith("/dev/")) throw new Error("no pseudo-terminal: ptsname failed");
    // (held for the PTY's life: see the header; O_NOCTTY, so it never becomes this process's controlling terminal)
    slaveFd = openSlave(slavePath, fsConstants.O_RDWR | fsConstants.O_NOCTTY | O_CLOEXEC);
    const termios = new Uint8Array(TERMIOS_BYTES);
    if (c.tcgetattr(slaveFd, ffi.ptr(termios)) !== 0) throw new Error("no pseudo-terminal: tcgetattr failed");
    const fields = new DataView(termios.buffer);
    fields.setUint32(0, fields.getUint32(0, true) | TERMINAL_MODES.inputAdd, true);
    fields.setUint32(8, fields.getUint32(8, true) | TERMINAL_MODES.controlAdd, true);
    if (c.tcsetattr(slaveFd, TCSANOW, ffi.ptr(termios)) !== 0) throw new Error("no pseudo-terminal: tcsetattr failed");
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
  } catch (error) {
    // (nothing half-made stays open: the fallback to Bun.Terminal starts from a clean slate)
    if (slaveFd >= 0) { try { closeSync(slaveFd); } catch { /* (closed) */ } }
    try { closeSync(masterFd); } catch { /* (closed) */ }
    throw error;
  }
}

/** The exec step's command line (pty-exec.mjs under this Bun); a compiled host replaces argv() (itself, a marker). */
export const ptyExecCommand = { argv: () => [process.execPath, fileURLToPath(new URL("./pty-exec.mjs", import.meta.url))] };

/** The file execve runs for `name`: a path as given; a bare name looked up on the command's own PATH, else as given. */
function executableFor(name, env) {
  if (name.includes("/")) return name;
  for (const dir of String(env.PATH ?? "").split(delimiter)) {
    if (!dir.startsWith("/")) continue;
    const candidate = join(dir, name);
    try { accessSync(candidate, fsConstants.X_OK); return candidate; } catch { /* (next) */ }
  }
  return name;
}

/**
 * Starts `argv` on the PTY in a new session, with exactly `env`, in `cwd`, its argv[0] `argv0` when given. Returns the
 * Bun subprocess; its pid is the session's id (setsid makes the exec step the leader, and execve keeps the pid).
 */
export function spawnOnPty(pty, argv, { cwd, env, argv0 = null }) {
  const spec = {
    slave: pty.slavePath,
    cwd,
    file: executableFor(argv[0], env),
    argv: [typeof argv0 === "string" && argv0 ? argv0 : argv[0], ...argv.slice(1)],
    env,
  };
  // (the exec step starts in "/", never in the command's directory: Bun reads a bunfig.toml (and runs its preloads)
  //  from its working directory, which a project controls; the step changes to `cwd` itself, just before execve)
  const child = globalThis.Bun.spawn(ptyExecCommand.argv(), { cwd: "/", env: {}, detached: true, stdio: ["pipe", "ignore", "ignore"] });
  // (the spec through stdin, never argv: argv is readable by every user of the machine in /proc)
  child.stdin.write(JSON.stringify(spec));
  child.stdin.end();
  return child;
}
