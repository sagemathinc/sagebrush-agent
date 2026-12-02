// Exit only once stdout and stderr have handed everything written to them to the OS. process.exit() right after a write
// to a pipe can drop what is still queued when the reader is slow (a full pipe), so a machine reading our JSON lines (a
// pod's PID-1 agent reading `host pair --no-tty`) would see none of them. A write's callback runs once that write, and
// every write before it, is flushed, so an empty write after the last line is the barrier.

/** Wait until `stream` has flushed everything written so far (a stream already closed or broken counts as done). */
export function flushed(stream) {
  return new Promise((resolve) => {
    if (!stream || stream.destroyed || stream.writableEnded) { resolve(); return; }
    try { stream.write("", () => resolve()); } catch { resolve(); }
  });
}

/** Flush stdout and stderr, then exit with `code`. */
export async function flushAndExit(code, { stdout = process.stdout, stderr = process.stderr, exit = (c) => process.exit(c) } = {}) {
  await Promise.all([flushed(stdout), flushed(stderr)]);
  exit(code);
}
