// The host's state in ONE SQLite file (design §4, William Dec 8: "Strong yes"), document by document: a SqliteState
// is DurableState's exact contract (store.mjs: attach, get, pick, commit, sync, reload, assertWritable, poisoned; one
// writer under the host store owner's lock; the full closed check on load and on every candidate; poison on any doubt;
// a lost lock ends the view for good), with the document kept as a row of host.db instead of a file. A commit is one
// SQLite transaction (WAL, synchronous=FULL: durable when it returns, one fsync of the log), compared against what this
// view last committed and read back before it is published. A document is moved in from its old file once: imported
// in the same transaction that creates its row, checked first, and the file renamed to <name>.migrated afterwards.
// Readable with any SQLite tool: `sqlite3 host.db 'select name, updated_ms from documents'`.
import * as fs from "node:fs";
import { dirname } from "node:path";
import { refuse } from "../bytes.mjs";

const sqlite = typeof globalThis.Bun !== "undefined"
  ? await import("bun:sqlite").then((module) => ({ open: (path) => new module.Database(path, { create: true, strict: true }) }))
  : await import("node:sqlite").then((module) => ({ open: (path) => new module.DatabaseSync(path) })).catch(() => null);

/** Whether this runtime has a built-in SQLite (Bun's, or Node's node:sqlite). */
export const sqliteAvailable = () => sqlite !== null;

const databases = new Map();

/**
 * The host's database at `path` (one handle per path in this process): created 0600, WAL, synchronous=FULL, with the
 * documents table.
 */
export function openHostDb(path) {
  const existing = databases.get(path);
  if (existing) return existing;
  if (!sqlite) refuse("preflight_missing", "no built-in SQLite in this runtime");
  fs.mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  // (created owner-only before SQLite opens it: its -wal and -shm files take the database file's mode)
  try {
    fs.closeSync(fs.openSync(path, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600));
  } catch (error) {
    if (error?.code !== "EEXIST") throw error;
  }
  const database = sqlite.open(path);
  database.exec("PRAGMA journal_mode=WAL");
  database.exec("PRAGMA synchronous=FULL");
  database.exec("CREATE TABLE IF NOT EXISTS documents (name TEXT PRIMARY KEY, text TEXT NOT NULL, updated_ms INTEGER NOT NULL)");
  const handle = {
    database,
    read: (name) => database.prepare("SELECT text FROM documents WHERE name = ?").get(name)?.text ?? null,
    write: (name, text) => database.prepare("INSERT INTO documents (name, text, updated_ms) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET text = excluded.text, updated_ms = excluded.updated_ms").run(name, text, Date.now()),
    transaction: (work) => {
      database.exec("BEGIN IMMEDIATE");
      try {
        const result = work();
        database.exec("COMMIT");
        return result;
      } catch (error) {
        try { database.exec("ROLLBACK"); } catch { /* (no transaction left) */ }
        throw error;
      }
    },
    close: () => { databases.delete(path); database.close(); },
  };
  databases.set(path, handle);
  return handle;
}

const clone = (value) => structuredClone(value);
function deepFreeze(value) {
  if (value !== null && typeof value === "object") {
    Object.freeze(value);
    for (const key of Object.keys(value)) deepFreeze(value[key]);
  }
  return value;
}
const stored = (state) => {
  const text = `${JSON.stringify(state)}\n`;
  return { text, state: JSON.parse(text) };
};

export class SqliteState {
  #handle; #name; #check; #lock; #current = null; #text = null; #poisoned = false;

  /**
   * Document `name` of `handle` (openHostDb) under the lock the host store owner holds. Absent: imported from
   * `legacyPath` when that file exists (checked first), else created from `initial()`.
   */
  static attach(handle, name, { check, initial, lock, legacyPath = null }) {
    if (!lock || typeof lock.held !== "function" || !lock.held()) refuse("in_progress", `${name}: no writer lock`);
    const view = new SqliteState(handle, name, check, lock);
    view.#attach(initial, legacyPath);
    return view;
  }

  constructor(handle, name, check, lock) { this.#handle = handle; this.#name = name; this.#check = check; this.#lock = lock; }

  #attach(initial, legacyPath) {
    this.#poisoned = true;
    let imported = false;
    this.#handle.transaction(() => {
      if (this.#handle.read(this.#name) !== null) return;
      let state;
      if (legacyPath && fs.existsSync(legacyPath)) {
        try { state = JSON.parse(fs.readFileSync(legacyPath, "utf8")); } catch { refuse("bad_form", `${this.#name}: the old file is corrupt`); }
        imported = true;
      } else {
        state = initial();
      }
      const { text, state: parsed } = stored(state);
      this.#check(parsed);
      this.#handle.write(this.#name, text);
    });
    if (imported) fs.renameSync(legacyPath, `${legacyPath}.migrated`);
    this.#load();
  }

  #lockCheck() {
    if (this.#lock.closed) refuse("in_progress", `${this.#name}: the host store is closed`);
    if (!this.#lock.held()) { this.#poisoned = true; refuse("outcome_unknown", `${this.#name}: the writer lock was lost; reopen`); }
  }

  #guard() {
    this.#lockCheck();
    if (this.#poisoned) refuse("outcome_unknown", `${this.#name}: uncertain; reload`);
  }

  #load() {
    this.#poisoned = true;
    const text = this.#handle.read(this.#name);
    let parsed;
    try { parsed = JSON.parse(text); } catch { refuse("bad_form", `${this.#name}: corrupt`); }
    this.#check(parsed);
    this.#current = deepFreeze(parsed);
    this.#text = text;
    this.#poisoned = false;
  }

  get poisoned() { return this.#poisoned || !this.#lock.held(); }

  assertWritable() { this.#guard(); }

  get() { this.#guard(); return clone(this.#current); }

  pick(select) { this.#guard(); return clone(select(this.#current)); }

  commit(mutate) {
    this.#guard();
    const candidate = clone(this.#current);
    mutate(candidate);
    const { text, state } = stored(candidate);
    this.#check(state);
    try {
      this.#handle.transaction(() => {
        if (this.#handle.read(this.#name) !== this.#text) refuse("outcome_unknown", `${this.#name}: changed in the database`);
        this.#lockCheck();
        this.#handle.write(this.#name, text);
      });
      if (this.#handle.read(this.#name) !== text) refuse("outcome_unknown", `${this.#name}: read-back differs`);
      this.#lockCheck();
    } catch (error) {
      this.#poisoned = true;
      throw error;
    }
    this.#current = deepFreeze(state);
    this.#text = text;
    return clone(this.#current);
  }

  /** The committed state made durable again: a full checkpoint of the log, then read back. */
  sync() {
    this.#guard();
    try {
      this.#handle.database.exec("PRAGMA wal_checkpoint(FULL)");
      if (this.#handle.read(this.#name) !== this.#text) refuse("outcome_unknown", `${this.#name}: read-back differs`);
      this.#lockCheck();
    } catch (error) {
      this.#poisoned = true;
      throw error;
    }
  }

  reload() {
    this.#lockCheck();
    this.#load();
    return this.get();
  }
}
