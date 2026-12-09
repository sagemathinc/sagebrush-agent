// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404), as terminal-helper.mjs, which starts it.
//
// The exec step of a terminal on our own PTY (pty-linux.mjs), on Linux under Bun: `bun pty-exec.mjs`, started by the
// helper in a new session (Bun.spawn detached, so setsid: this process is the session's leader, with no controlling
// terminal yet) and with an EMPTY environment, so nothing configured for the command changes how this step runs. It
//   1. reads its spec, one JSON text, from stdin (a pipe; never from argv, which every user of the machine can read in
//      /proc, nor from the environment): { slave, file, argv, env };
//   2. opens the slave and makes it the controlling terminal (TIOCSCTTY), and fds 0, 1 and 2;
//   3. execve(file, argv, env): the command replaces this process exactly as configured (its own argv[0], its own
//      environment, untouched by any shell), in the same process, so its pid is still the session's id.
// If anything fails, one line on stderr (by then the terminal) and exit 127, as a shell says "command not found".
import { closeSync, openSync, readFileSync, writeSync, constants as fsConstants } from "node:fs";

const TIOCSCTTY = 0x540e;

export async function main() {
  let spec;
  try {
    spec = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    process.exit(127);
  }
  const { dlopen, FFIType, ptr } = await import("bun:ffi");
  const libc = dlopen("libc.so.6", {
    ioctl: { args: [FFIType.i32, FFIType.u64, FFIType.u64], returns: FFIType.i32 },
    dup2: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 },
    execve: { args: [FFIType.ptr, FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
  }).symbols;
  // (a session leader's open of a terminal without O_NOCTTY makes it the controlling one; TIOCSCTTY says so outright)
  const terminalFd = openSync(spec.slave, fsConstants.O_RDWR);
  libc.ioctl(terminalFd, TIOCSCTTY, 0);
  for (const target of [0, 1, 2]) {
    if (libc.dup2(terminalFd, target) !== target) process.exit(127);
  }
  if (terminalFd > 2) closeSync(terminalFd);
  // (C strings, and NULL-terminated arrays of pointers to them, kept alive in `keep` until execve)
  const keep = [];
  const cString = (text) => {
    const bytes = Buffer.from(`${text}\0`, "utf8");
    keep.push(bytes);
    return bytes;
  };
  const pointerArray = (texts) => {
    const pointers = new BigUint64Array(texts.length + 1);
    texts.forEach((text, index) => {
      pointers[index] = BigInt(ptr(cString(text)));
    });
    keep.push(pointers);
    return pointers;
  };
  const environment = Object.entries(spec.env).map(([name, value]) => `${name}=${value}`);
  libc.execve(ptr(cString(spec.file)), ptr(pointerArray(spec.argv)), ptr(pointerArray(environment)));
  // (execve returned: it failed)
  writeSync(2, `${spec.argv[0] ?? spec.file}: can't run ${spec.file}\r\n`);
  process.exit(127);
}

if (import.meta.main) await main();
