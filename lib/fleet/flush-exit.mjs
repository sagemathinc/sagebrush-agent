// Exit only once stdout and stderr have handed everything written to them to the OS. process.exit() right after a write
// to a pipe can drop what is still queued when the reader is slow (a full pipe), so a machine reading our JSON lines (a
// pod's PID-1 agent reading `host pair --no-tty`) would see none of them. A write's callback runs once that write, and
// every write before it, is flushed, so an empty write after the last line is the barrier.
//
// The barrier is bounded both ways: a reader that went away (EPIPE, the stream's 'error') ends the wait at once and the
// command's own exit code stands (no unhandled-error trace); a reader that keeps the pipe open but never reads ends it
// after FLUSH_MS, so the process always exits.

export const FLUSH_MS = 5000;

/** Wait until `stream` has flushed everything written so far, it errored (a closed reader), or `ms` passed. */
export function flushed(stream, { ms = FLUSH_MS } = {}) {
  return new Promise((resolve) => {
    if (!stream || stream.destroyed || stream.writableEnded) { resolve(); return; }
    let t = null;
    const done = () => { if (t) clearTimeout(t); resolve(); };
    stream.on("error", done); // (on, not once: a second EPIPE must not become an unhandled 'error')
    t = setTimeout(done, ms); // (ref'd: it keeps the process alive exactly until the bound)
    try { stream.write("", () => done()); } catch { done(); }
  });
}

/** Flush stdout and stderr (each bounded by `ms`), then exit with `code`. */
export async function flushAndExit(code, { stdout = process.stdout, stderr = process.stderr, exit = (c) => process.exit(c), ms = FLUSH_MS } = {}) {
  await Promise.all([flushed(stdout, { ms }), flushed(stderr, { ms })]);
  exit(code);
}

/**
 * Run a CLI mode: the output streams' errors are handled BEFORE `main` starts (a reader that closes stdout or stderr
 * mid-command is EPIPE on the next write, which must not abort the command, e.g. a pairing in progress: the output is
 * lost, the work isn't), then `main(argv)`, then flushAndExit with its code.
 */
export async function runCommand(main, argv, { stdout = process.stdout, stderr = process.stderr, exit = (c) => process.exit(c), ms = FLUSH_MS } = {}) {
  for (const s of [stdout, stderr]) s?.on?.("error", () => {}); // (on, not once: every later EPIPE too)
  await flushAndExit(await main(argv), { stdout, stderr, exit, ms });
}
