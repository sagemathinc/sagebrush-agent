// Host supervisor (design: agent-autonomous-host-supervisor-freeze-r3.1.md §2.2, §3.3): durable root-only state with
// one writer per host.
//
// - **One writer.** The host store owner (host-store.mjs) takes ONE flock(2) on `<root>/.lock` for its lifetime, through
//   util-linux flock(1) holding the lock in a child that exits when our end of its stdin closes (so the lock dies with
//   this process, even on SIGKILL). A second open while the lock is held refuses with `in_progress`.
// - **Commit, then publish.** A change is built on a copy of the current state, checked against the full closed shape,
//   written to a temp file, fsynced, renamed into place, and the directory fsynced. Only then does the instance publish
//   it. Before each commit the file is re-read and must equal what the instance last committed.
// - **Poison on doubt.** If any write step fails, or the re-read differs, the instance is poisoned: every read and
//   write refuses with `outcome_unknown` until `reload()` re-reads a valid file from disk. So memory never answers
//   with authority the disk doesn't hold.

import { spawn } from "node:child_process";
import * as fs from "node:fs";
import { basename, dirname, join } from "node:path";
import { refuse } from "../bytes.mjs";

/** The real filesystem steps of a durable write; tests replace single steps to inject failures. */
export const realIo = Object.freeze({
  open: (p, flags, mode) => fs.openSync(p, flags, mode),
  write: (fd, buf, off, len) => fs.writeSync(fd, buf, off, len),
  fsync: (fd) => fs.fsyncSync(fd),
  close: (fd) => fs.closeSync(fd),
  rename: (a, b) => fs.renameSync(a, b),
});

/**
 * Write `data` to `dir/name` atomically and durably (temp, fsync, rename, fsync of the directory), with file mode `mode`
 * (default 0600; set on the temp file before it is renamed, so the name never has a wider mode). Throws on any failure.
 */
export function writeDurable(dir, name, data, io = realIo, mode = 0o600) {
  const tmp = join(dir, `.${name}.${process.pid}.tmp`);
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const fd = io.open(tmp, "w", mode);
  try {
    fs.fchmodSync(fd, mode); // open's mode is filtered by the umask, and ignored for a crashed write's leftover temp
    // A write may be short; loop until every byte is written, and treat a zero or impossible count as an error.
    for (let off = 0; off < buf.length;) {
      const n = io.write(fd, buf, off, buf.length - off);
      if (!Number.isSafeInteger(n) || n <= 0 || n > buf.length - off) throw Object.assign(new Error("short write"), { code: "EIO" });
      off += n;
    }
    io.fsync(fd);
  } finally { io.close(fd); }
  // Read the temp file back before it replaces anything: a write that lied about its count never reaches the name.
  if (!fs.readFileSync(tmp).equals(buf)) { try { fs.unlinkSync(tmp); } catch {} throw Object.assign(new Error("temp read-back differs"), { code: "EIO" }); }
  io.rename(tmp, join(dir, name));
  const dfd = io.open(dir, "r");
  try { io.fsync(dfd); } finally { io.close(dfd); }
}

/**
 * Make the directory `dir` (absent: the caller checked, under its lock) whole: made at a temporary sibling
 * (`.<name>.tmp`), given its mode and owner there (`chown(path)`), then renamed into place and the parent fsynced. So a
 * crash never leaves `dir` with a mode the umask narrowed, or another owner: it is there finished, or not at all. A
 * temporary left by a crash (always empty: nothing is written into it) is removed first.
 */
export function mkdirWhole(dir, mode, { fsx = fs, io = realIo, chown = () => {} } = {}) {
  const parent = dirname(dir), tmp = join(parent, `.${basename(dir)}.tmp`);
  let st = null;
  try { st = fsx.lstatSync(tmp); } catch (e) { if (e?.code !== "ENOENT") throw e; }
  if (st) { if (st.isDirectory()) fsx.rmdirSync(tmp); else fsx.unlinkSync(tmp); }
  fsx.mkdirSync(tmp, { mode });
  fsx.chmodSync(tmp, mode);
  chown(tmp);
  io.rename(tmp, dir);
  const dfd = io.open(parent, "r");
  try { io.fsync(dfd); } finally { io.close(dfd); }
}

/**
 * Many files written as writeDurable writes one (a temporary written whole, synced, read back, renamed over the name),
 * concurrently (at most `parallel` at once: the filesystem batches their syncs), then the directory synced ONCE, after
 * every rename. entries: [[name, data]]. Resolves to one result per entry, in order: { name } once it is durable, or
 * { error } (a temporary left by a failure is the caller's to ignore: it is never at the name).
 */
export async function writeDurableEach(dir, entries, { parallel = 32, mode = 0o600 } = {}) {
  const out = [];
  for (let at = 0; at < entries.length; at += parallel) {
    const rs = await Promise.allSettled(entries.slice(at, at + parallel).map(async ([name, data]) => {
      const tmp = join(dir, `.${name}.${process.pid}.tmp`);
      const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
      const h = await fs.promises.open(tmp, "w", mode);
      try { await h.chmod(mode); await h.writeFile(buf); await h.sync(); } finally { await h.close(); }
      if (!(await fs.promises.readFile(tmp)).equals(buf)) { await fs.promises.rm(tmp, { force: true }); throw Object.assign(new Error("temp read-back differs"), { code: "EIO" }); }
      await fs.promises.rename(tmp, join(dir, name));
      return name;
    }));
    out.push(...rs.map((r) => (r.status === "fulfilled" ? { name: r.value } : { error: r.reason })));
  }
  if (out.some((r) => r.name)) {
    // (the renames durable: none is reported written before this sync; a failed sync fails every one of them)
    try { const dfd = fs.openSync(dir, "r"); try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); } } catch (e) {
      return out.map((r) => (r.name ? { error: e } : r));
    }
  }
  return out;
}

/**
 * Create `dir/name` holding exactly `data`, never replacing an existing file (exclusive create, whole write, fsync of
 * file and directory, read-back). If the file already exists with exactly these bytes, that is the same write done
 * before: fine. With `completePrefix` (a name bound to one content), an empty file or a strict prefix of `data` is this
 * write interrupted, and is completed (temp, rename). Any other existing content refuses. Throws on any failure.
 */
export function writeExclusive(dir, name, data, io = realIo, { completePrefix = false } = {}) {
  const path = join(dir, name);
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  let fd;
  try { fd = io.open(path, "wx", 0o600); } catch (e) {
    if (e?.code !== "EEXIST") throw e;
    const have = fs.readFileSync(path);
    // (completePrefix: a file empty, or a strict prefix of these bytes, is this write interrupted before it was whole
    //  (the caller's names are bound to one content). Completed by a fresh temp file renamed over it, durably. Any
    //  other content still refuses)
    if (completePrefix && have.length < buf.length && buf.subarray(0, have.length).equals(have)) return replaceDurable(dir, name, buf, io);
    if (!have.equals(buf)) throw Object.assign(new Error("a different file already has this name"), { code: "EEXIST" });
    // The same bytes, possibly left by an earlier attempt that crashed before they were durable: make them durable now
    // (fsync the file and the directory, read back) before anyone relies on them.
    const efd = io.open(path, "r");
    try { io.fsync(efd); } finally { io.close(efd); }
    const dfd = io.open(dir, "r");
    try { io.fsync(dfd); } finally { io.close(dfd); }
    if (!fs.readFileSync(path).equals(buf)) throw Object.assign(new Error("read-back differs"), { code: "EIO" });
    return;
  }
  try {
    try {
      for (let off = 0; off < buf.length;) {
        const n = io.write(fd, buf, off, buf.length - off);
        if (!Number.isSafeInteger(n) || n <= 0 || n > buf.length - off) throw Object.assign(new Error("short write"), { code: "EIO" });
        off += n;
      }
      io.fsync(fd);
    } finally { io.close(fd); }
    const dfd = io.open(dir, "r");
    try { io.fsync(dfd); } finally { io.close(dfd); }
    if (!fs.readFileSync(path).equals(buf)) throw Object.assign(new Error("read-back differs"), { code: "EIO" });
  } catch (e) {
    // A file this call created but couldn't complete is removed, so a retry can create it whole.
    try { fs.unlinkSync(path); } catch {}
    throw e;
  }
}

/** writeExclusive's completion of its own interrupted write: temp (created afresh), whole write, fsync, rename, directory fsync, read-back. */
function replaceDurable(dir, name, buf, io) {
  const path = join(dir, name), tmp = join(dir, `.${name}.${process.pid}.tmp`);
  try { fs.unlinkSync(tmp); } catch (e) { if (e?.code !== "ENOENT") throw e; }
  const fd = io.open(tmp, "wx", 0o600);
  try {
    for (let off = 0; off < buf.length;) {
      const n = io.write(fd, buf, off, buf.length - off);
      if (!Number.isSafeInteger(n) || n <= 0 || n > buf.length - off) throw Object.assign(new Error("short write"), { code: "EIO" });
      off += n;
    }
    io.fsync(fd);
  } finally { io.close(fd); }
  io.rename(tmp, path);
  const dfd = io.open(dir, "r");
  try { io.fsync(dfd); } finally { io.close(dfd); }
  if (!fs.readFileSync(path).equals(buf)) throw Object.assign(new Error("read-back differs"), { code: "EIO" });
}

/** Linux: is `pid` a live process (present in /proc and not a zombie)? */
function alive(pid) {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    const state = stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3);
    return state !== "Z" && state !== "X";
  } catch { return false; }
}

/** Take the host's single-writer lock on `dir` (the host store owner calls this once). Resolves to { release() } or refuses with `in_progress`. */
export function lockDir(dir, { waitMs = 0 } = {}) {
  // A missing lock file is created here, exclusively and exactly 0600 (flock would create it with the umask's mode); an
  // existing one is left as it is.
  const path = join(dir, ".lock");
  let fd = null;
  try { fd = fs.openSync(path, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600); fs.fchmodSync(fd, 0o600); } catch (e) {
    if (e?.code !== "EEXIST") return Promise.reject(e);
  } finally { if (fd !== null) fs.closeSync(fd); }
  return lockFile(path, { waitMs });
}

// (on Linux under Bun, flock(2) itself through bun:ffi: the same lock as flock(1)'s, so an older host still excludes
//  this one and back, held by this process with no helper (a flock and a cat per lock); elsewhere flock(1), below)
const libcFlock = typeof globalThis.Bun !== "undefined" && process.platform === "linux"
  ? await import("bun:ffi").then(({ dlopen, FFIType }) => dlopen("libc.so.6", { flock: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 } }).symbols.flock).catch(() => null)
  : null;
const LOCK_SH = 1, LOCK_EX = 2, LOCK_NB = 4, O_CLOEXEC = 0o2000000;

/** lockFile on this process's own descriptor (O_CLOEXEC: no child ever holds it); its close is the release. */
async function lockFileInProcess(path, { waitMs, shared }) {
  const fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_CREAT | fs.constants.O_NOFOLLOW | O_CLOEXEC, 0o600);
  const deadline = Date.now() + waitMs;
  for (;;) {
    if (libcFlock(fd, (shared ? LOCK_SH : LOCK_EX) | LOCK_NB) === 0) break;
    if (Date.now() >= deadline) {
      fs.closeSync(fd);
      refuse("in_progress", "another writer holds this state");
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  const lock = {
    closed: false,
    lost: false,
    release: async () => { if (!lock.closed) { lock.closed = true; try { fs.closeSync(fd); } catch { /* (closed) */ } } },
    held: () => !lock.closed,
    // (no helper: the holder is this process, which a sweep of this uid's processes never ends)
    pid: process.pid,
  };
  return lock;
}

/**
 * Take a flock(2) on the file `path` (exclusive, or shared with `shared: true`), held by a child process that inherits
 * this process's cgroup and exits when our end of its stdin closes (on Linux under Bun, by this process itself:
 * lockFileInProcess). Resolves to { release(), held() } or refuses with `in_progress` when the lock isn't free within
 * waitMs.
 */
export function lockFile(path, { waitMs = 0, shared = false } = {}) {
  if (libcFlock) return lockFileInProcess(path, { waitMs, shared });
  return new Promise((resolve, reject) => {
    // -n: refuse at once; -w: wait at most waitMs (flock's conflict exit code covers the timeout too).
    const wait = waitMs > 0 ? ["-w", (waitMs / 1000).toFixed(3)] : ["-n"];
    const child = spawn("flock", [...wait, ...(shared ? ["-s"] : []), "-E", "75", path, "sh", "-c", "echo locked; exec cat >/dev/null"], {
      stdio: ["pipe", "pipe", "ignore"],
    });
    let settled = false, out = "";
    const done = (fn) => { if (!settled) { settled = true; fn(); } };
    child.on("error", () => done(() => { try { refuse("preflight_missing", "flock is unavailable"); } catch (e) { reject(e); } }));
    child.on("exit", (code) => done(() => {
      try { refuse(code === 75 ? "in_progress" : "preflight_missing", code === 75 ? "another writer holds this state" : "the state lock failed"); } catch (e) { reject(e); }
    }));
    child.stdout.on("data", (b) => {
      out += b;
      if (out.startsWith("locked\n")) done(() => {
        child.unref(); child.stdout.unref?.(); child.stdin.unref?.();
        const lock = {
          closed: false,
          lost: false,
          // While releasing, the child is referenced again, so an otherwise idle process (a standalone stop-all) stays
          // alive until the lock is really gone and release resolves.
          release: () => new Promise((r) => {
            lock.closed = true;
            if (child.exitCode !== null || child.signalCode !== null) return r();
            child.ref();
            child.once("exit", () => r());
            child.stdin.end();
          }),
          // Asked of the OS, not only of Node's exit event (which can lag): the lock's holder must still be a live,
          // non-zombie process.
          held: () => !lock.closed && !lock.lost && child.exitCode === null && child.signalCode === null && alive(child.pid),
          // (the helper's pid: a sweep of this uid's processes spares it and its child, or the lock goes with it)
          pid: child.pid,
        };
        // If flock dies, an inherited copy of the lock may live on in its helper: close our end so that exits too.
        child.once("exit", () => { lock.lost = true; child.stdin.destroy(); });
        resolve(lock);
      });
    });
  });
}

const clone = (v) => structuredClone(v);
/** `v`, plain JSON (objects, arrays, primitives) as JSON.parse makes it, frozen all the way down. Returns `v`. */
function deepFreeze(v) {
  if (v !== null && typeof v === "object") {
    Object.freeze(v);
    for (const k of Object.keys(v)) deepFreeze(v[k]);
  }
  return v;
}
/**
 * A state as it will be stored: its text, and that text parsed back. The parsed copy is what is checked and what is
 * published, so memory is exactly the disk's text and shares no object with the caller (a grafted, shallow-frozen
 * object or a Date or Map can't leave a mutable reference into it, #217 SEC).
 */
function stored(state) {
  const text = `${JSON.stringify(state)}\n`;
  return { text, state: JSON.parse(text) };
}

/** Documents moved into the host's SQLite database (sqlite-state.mjs): `<dir>/<name>` -> attach(options). */
const documentRoutes = new Map();
/** From now on in this process, DurableState.attach(dir, name, ...) attaches `attach(options)` (a SqliteState). */
export function routeDocument(dir, name, attach) { documentRoutes.set(join(dir, name), attach); }

export class DurableState {
  #dir; #name; #check; #io; #cur = null; #text = null; #poisoned = false; #lock;

  /**
   * A durable state file `dir/name` under a lock the HOST STORE OWNER already holds (it never locks by itself).
   * Created from `initial()` if absent. `check(state)` validates the full closed shape and throws a FleetError on
   * anything else; it runs at load and on every candidate.
   */
  static attach(dir, name, { check, initial, io = realIo, lock }) {
    const route = documentRoutes.get(join(dir, name));
    if (route) return route({ check, initial, lock });
    if (!lock || typeof lock.held !== "function" || !lock.held()) refuse("in_progress", `${name}: no writer lock`);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const s = new DurableState(dir, name, check, io, lock);
    if (!fs.existsSync(join(dir, name))) s.#commitFirst(initial());
    else s.#load();
    return s;
  }

  constructor(dir, name, check, io, lock) { this.#dir = dir; this.#name = name; this.#check = check; this.#io = io; this.#lock = lock; }

  // Losing the lock (its holder process died, or the owner closed) ends this view for good: a reload can't restore
  // exclusion, so every later call refuses and the caller must open a new host store.
  #guard() {
    this.#lockCheck();
    if (this.#poisoned) refuse("outcome_unknown", `${this.#name}: uncertain; reload`);
  }

  // A closed store refuses as closed (in_progress); a lost lock is uncertain authority (outcome_unknown). Neither is
  // ever undone by reload: the caller opens a new host store.
  #lockCheck() {
    if (this.#lock.closed) refuse("in_progress", `${this.#name}: the host store is closed`);
    if (!this.#lock.held()) { this.#poisoned = true; refuse("outcome_unknown", `${this.#name}: the writer lock was lost; reopen`); }
  }

  #readDisk() {
    let text, parsed;
    try { text = fs.readFileSync(join(this.#dir, this.#name), "utf8"); parsed = JSON.parse(text); } catch { refuse("bad_form", `${this.#name}: corrupt`); }
    this.#check(parsed);
    return { text, parsed };
  }

  #load() {
    this.#poisoned = true; // uncertain until a valid file has been read; cleared only on success
    const { text, parsed } = this.#readDisk();
    this.#cur = deepFreeze(parsed); this.#text = text; this.#poisoned = false;
  }

  #commitFirst(initial) {
    const { text, state } = stored(initial);
    this.#check(state);
    writeDurable(this.#dir, this.#name, text, this.#io);
    if (fs.readFileSync(join(this.#dir, this.#name), "utf8") !== text) refuse("outcome_unknown", `${this.#name}: read-back differs`);
    this.#cur = deepFreeze(state); this.#text = text;
  }

  get poisoned() { return this.#poisoned || !this.#lock.held(); }

  /** Refuses unless this view may write now (lock held, not poisoned): for writes next to the state file. */
  assertWritable() { this.#guard(); }

  /** A copy of the committed state. Refuses while poisoned or without the lock. */
  get() { this.#guard(); return clone(this.#cur); }

  /**
   * A copy of `select(committed)`, refused exactly as get() is. Only what `select` returns is copied, so one record's
   * read costs that record, not the whole state (a registry lookup per agent was a whole-registry copy, B08 F2).
   * `select` sees the committed state itself, which is deeply frozen: it can't change it, now or through a reference
   * it keeps, so memory never moves without a commit (#216 SEC hold).
   */
  pick(select) { this.#guard(); return clone(select(this.#cur)); }

  /**
   * Commit `mutate(candidate)` (it edits the copy in place and may throw to refuse, leaving everything unchanged).
   * Returns the new committed state.
   */
  commit(mutate) {
    this.#guard();
    const candidate = clone(this.#cur);
    mutate(candidate);                                  // a refusal here changes nothing
    const { text, state } = stored(candidate);
    this.#check(state);
    try {
      let disk;
      try { disk = fs.readFileSync(join(this.#dir, this.#name), "utf8"); } catch { disk = null; }
      if (disk !== this.#text) refuse("outcome_unknown", `${this.#name}: changed on disk`);
      this.#lockCheck();
      writeDurable(this.#dir, this.#name, text, this.#io);
      // Read back what is now on disk; publish only if it is exactly what we meant to write, still under the lock.
      if (fs.readFileSync(join(this.#dir, this.#name), "utf8") !== text) refuse("outcome_unknown", `${this.#name}: read-back differs`);
      this.#lockCheck();
    } catch (e) { this.#poisoned = true; throw e; }
    this.#cur = deepFreeze(state); this.#text = text;
    return clone(this.#cur);
  }

  /**
   * Make the committed state durable again: fsync its file, then its directory, and read it back. For a retry that
   * finds its own earlier write already in place: that write may have been renamed into place and then failed its
   * directory's fsync, so seeing it is not knowing it is durable. Any failure poisons the view and throws.
   */
  sync() {
    this.#guard();
    try {
      for (const p of [join(this.#dir, this.#name), this.#dir]) {
        const fd = this.#io.open(p, "r");
        try { this.#io.fsync(fd); } finally { this.#io.close(fd); }
      }
      if (fs.readFileSync(join(this.#dir, this.#name), "utf8") !== this.#text) refuse("outcome_unknown", `${this.#name}: read-back differs`);
      this.#lockCheck();
    } catch (e) { this.#poisoned = true; throw e; }
  }

  /** Re-read the file; clears the poison only if it is valid. Never restores a lost lock. */
  reload() {
    this.#lockCheck();
    this.#load();
    return this.get();
  }
}

/** Exact-keys check for closed records. */
export const exactKeys = (o, keys) => o !== null && typeof o === "object" && !Array.isArray(o)
  && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
