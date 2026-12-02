// The tests' temporary directories: each made under the system's temporary directory with the caller's prefix
// (mkdtemp), and every one removed when the test process exits, whether it passed or failed.  Tests made them with
// mkdtempSync and never removed them: about 700,000 accumulated in /tmp on the shared machine (Dec 1 2026) and filled
// the disk.  SB_KEEP_TMP=1 keeps them, to look at after a failure.
import { chmodSync, lstatSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const made = [];
let armed = false;

export function tmpDir(prefix) {
  // (the handlers are in place before the first directory is made: a signal that comes while it is made is handled
  // once it is recorded, in the same turn)
  if (!armed) {
    armed = true;
    process.on("exit", removeAll);
    // (a test file the runner stops, at its timeout or on Ctrl-C, gets a signal and no "exit": removed, then the
    // same signal again with its default action, so the process still ends as it would have)
    for (const sig of ["SIGTERM", "SIGINT", "SIGHUP"]) process.once(sig, () => (removeAll(), process.kill(process.pid, sig)));
  }
  const dir = mkdtempSync(join(tmpdir(), prefix));
  made.push(dir);
  return dir;
}

// (a test may leave a directory without write permission, or a file in one: made writable again, then removed)
function writable(p) {
  let st;
  try {
    st = lstatSync(p);
  } catch {
    return;
  }
  if (!st.isDirectory()) return;
  try {
    chmodSync(p, 0o700);
  } catch {}
  let names = [];
  try {
    names = readdirSync(p);
  } catch {}
  for (const n of names) writable(join(p, n));
}

// One directory and everything in it, made writable first where a plain removal fails.
export function removeTree(dir) {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    writable(dir);
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {}
  }
}

export function removeAll() {
  if (process.env.SB_KEEP_TMP === "1") return;
  for (const dir of made.splice(0)) removeTree(dir);
}
