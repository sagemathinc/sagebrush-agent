// The user-mode host's start-restore (plans/host-stop-save-protocol.md (2), G3b part B): before the host serves, the
// home is restored from exactly the snapshot control recorded as this machine's final save, and the start's end is said
// on stderr, one line:
//   {"v":1,"restoring":"waiting_for_key"}  once, then every 60 s, while no repository key is held;
//   {"v":1,"restoring":{"done_bytes":N,"total_bytes":N|null}}  every 5 s while the restore runs;
//   then exactly one of {"v":1,"restored":{"snapshot":"<id>","bytes":N}} (exit 0: the host serves),
//   {"v":1,"restored":{"snapshot":null,"bytes":0}} (bound, never saved, and the repository proven empty),
//   {"v":1,"restored":null} (never bound: a new machine, at a fresh chain head), or
//   {"v":1,"restore_failed":"<storage|repo_mismatch|repo_ended|stale_chain|no_space|error>"} (exit 4: never serves).
// The rulings (plans/g3b-host-build.md): the chain's binding decides (binding(): {repo_id, key_fp} | 'never' |
// 'ended' | 'stale'); only 'never' at a fresh head starts a home with nothing in it. A bound machine restores the
// RECORDED snapshot (restore.json's "snapshot"), never the repository's newest; a recorded one that is missing is
// repo_mismatch. Bound with none recorded: empty only on positive proof (the repository opens with the key, its id is
// the binding's, its listing succeeds, and it holds zero snapshots); anything else fails. The repository's id is always
// checked against the binding's.

import * as fs from "node:fs";
import { join } from "node:path";
import { failWord, parseCredential, stageEngine, takeFile, unstageEngine, SHM_DIR, onTmpfs } from "./user-save.mjs";

export const RESTORE_FILE = "restore.json";
/** How often waiting_for_key is said again (the agent's 120 s liveness counts any restoring line). */
export const WAIT_KEY_MS = 60_000;
export const RESTORE_PROGRESS_MS = 5000;
/** A stale chain is read again this often, for at most STALE_MS, before the start fails as stale_chain. */
export const STALE_RETRY_MS = 5000;
export const STALE_MS = 120_000;
/** The staging directory inside the home: the restore writes here, then each entry is moved into place. */
export const STAGE_DIR = ".sagebrush-restore";
const HEX64 = /^[0-9a-f]{64}$/;

/** restore.json: the adopted credential (as save.json) and the recorded snapshot (64-hex rustic id, or null). */
export function parseRestoreFile(t) {
  let j;
  try { j = JSON.parse(t); } catch { return null; }
  if (j === null || typeof j !== "object" || Array.isArray(j) || !Object.hasOwn(j, "snapshot")) return null;
  const { snapshot, ...rest } = j;
  if (!(snapshot === null || (typeof snapshot === "string" && HEX64.test(snapshot)))) return null;
  const cred = parseCredential(JSON.stringify(rest));
  return cred ? { cred, snapshot } : null;
}

/** An engine error code during the start, as a restore_failed word. */
export function restoreWord(code) {
  if (code === "repository_missing" || code === "open_failed" || code === "snapshot_missing" || code === "config_invalid") return "repo_mismatch";
  if (code === "no_space" || code === "quota_exceeded") return "no_space";
  if (code === "destination_refused" || code === "destination_unavailable" || code === "config_missing") return "storage";
  return failWord(code) === "storage" ? "storage" : "error";
}

/** The bytes under `dir` (regular files), for the restore's progress; a file that goes away meanwhile counts 0. */
export function dirBytes(dir, fsx = fs) {
  let n = 0;
  const walk = (d) => {
    let names = [];
    try { names = fsx.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of names) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) { try { n += fsx.lstatSync(p).size; } catch { /* (gone) */ } }
    }
  };
  walk(dir);
  return n;
}

/**
 * The start's restore. o: { s, home, shm, binding (async: the chain's answer), repoKey (sync: the key or null),
 * whenKey (a promise that settles once a key is held), run (the engine, userBackupBinary), say, now, every,
 * clearEvery, sleep, uid, isTmpfs, fsx, cache, staleMs, retryMs }. Returns { code }: 0 after restored (any form),
 * 4 after restore_failed.
 */
export async function startRestore(o) {
  const fsx = o.fsx ?? fs, uid = o.uid ?? process.getuid(), now = o.now ?? Date.now, shm = o.shm ?? SHM_DIR;
  const isTmpfs = o.isTmpfs ?? ((p) => onTmpfs(p, fsx));
  const sleep = o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  const warn = (w) => o.say({ warning: w });
  const failed = (word) => { o.say({ restore_failed: word }); return { code: 4 }; };

  // (1) the chain's binding, at a fresh head: a stale answer is read again, for a bounded time, never acted on
  const t0 = now();
  let b;
  for (;;) {
    try { b = await o.binding(); } catch { b = "stale"; }
    if (b !== "stale" || now() - t0 >= (o.staleMs ?? STALE_MS)) break;
    await sleep(o.retryMs ?? STALE_RETRY_MS);
  }
  if (b === "stale") return failed("stale_chain");
  if (b === "ended") return failed("repo_ended");
  if (b !== "never" && (!b || typeof b !== "object" || !HEX64.test(b.repo_id ?? ""))) return failed("error");

  // (2) the repository key: waited for, never assumed. A new machine waits for it too: a host that serves always holds
  //  the key, so its first stop always makes the repository's first snapshot (sagebrush-gpu #258: never saved:null
  //  after member code ran)
  let key = o.repoKey();
  if (key === null) {
    o.say({ restoring: "waiting_for_key" });
    const again = o.every(() => o.say({ restoring: "waiting_for_key" }), WAIT_KEY_MS);
    try { await o.whenKey(); } finally { o.clearEvery(again); }
    key = o.repoKey();
    if (key === null) return failed("error");
  }
  if (b === "never") { o.say({ restored: null }); return { code: 0 }; }

  // (3) restore.json, read when the restore begins (the agent refreshes it while the key is awaited) and deleted
  let text = null;
  try { text = takeFile(join(shm, RESTORE_FILE), { uid, fsx }); } catch { return failed("storage"); }
  finally { if (fsx.existsSync(join(shm, RESTORE_FILE))) warn("restore_file_left"); }
  const file = text === null ? null : parseRestoreFile(text);
  if (!file) return failed(text === null ? "storage" : "error");
  if (file.cred.expires_at_ms - 30_000 <= now()) return failed("storage");

  let dir = null, result;
  try {
    let staged;
    let realHome = o.home;
    try { realHome = fsx.realpathSync(o.home); } catch { /* (as given) */ }
    try { staged = stageEngine({ shm, uid, isTmpfs, fsx, cred: file.cred, key, cache: o.cache, tag: "restore", home: realHome }); } catch (e) {
      if (e?.code !== "not_private" && e?.code !== "in_home") throw e;
      warn(e.code === "in_home" ? "staging_in_home" : "staging_not_private_tmpfs");
      return failed("error");
    }
    dir = staged.dir;
    result = await restoreWith(o, { fsx, now, ctx: staged.ctx, binding: b, snapshot: file.snapshot });
  } catch {
    result = { restore_failed: "error" };
  } finally {
    unstageEngine(dir, { shm, tag: "restore", fsx, warn });
  }
  o.say(result);
  return { code: result.restored !== undefined ? 0 : 4 };
}

/** (4)-(6) the repository checked against the binding, then the recorded snapshot restored (or proven absent). */
async function restoreWith(o, { fsx, now, ctx, binding, snapshot }) {
  const fail = (word) => ({ restore_failed: word });
  // (4) the repository opens with the key, and it is the binding's: its id, read from the config only the key opens
  const info = await o.run({ op: "repo" }, { ctx, ms: 300_000 });
  if (!info.ok) return fail(restoreWord(info.code));
  if (info.value.repo_id !== binding.repo_id) return fail("repo_mismatch");
  // (5) bound, never saved: an empty home only on positive proof (the listing succeeded and counted zero)
  if (snapshot === null) return info.value.snapshots === 0 ? { restored: { snapshot: null, bytes: 0 } } : fail("repo_mismatch");
  // (6) the recorded snapshot, exactly: listed, then restored into a fresh staging directory inside the home
  const list = await o.run({ op: "snapshots" }, { ctx, ms: 300_000 });
  if (!list.ok) return fail(restoreWord(list.code));
  const snap = list.value.snapshots.find((x) => x.id === snapshot);
  if (!snap) return fail("repo_mismatch");
  const source = snap.paths?.[0];
  if (typeof source !== "string" || !source.startsWith("/")) return fail("error");
  const base = join(o.home, STAGE_DIR);
  // (a staging directory left by a start that failed is the host's own: cleared before this one, never moved in)
  const st = (() => { try { return fsx.lstatSync(base); } catch { return null; } })();
  if (st && !st.isDirectory()) return fail("error");
  if (st) fsx.rmSync(base, { recursive: true, force: true });
  fsx.mkdirSync(base, { mode: 0o700 });
  const dest = join(base, "home"), digests = join(base, "digests.json");
  fsx.mkdirSync(dest, { mode: 0o700 });
  const total = snap.summary?.total_bytes_processed ?? null;
  const tick = o.every(() => o.say({ restoring: { done_bytes: dirBytes(dest, fsx), total_bytes: total } }), RESTORE_PROGRESS_MS);
  let r;
  try {
    r = await o.run({ op: "restore", snapshot, path: source.replace(/^\/+/, ""), dest, digests }, { ctx, ms: 7 * 24 * 3_600_000 });
  } finally { o.clearEvery(tick); }
  if (!r.ok) return fail(restoreWord(r.code));
  // (7) each restored entry moved into the home (a fresh pod's: the snapshot's version of a name replaces it)
  for (const name of fsx.readdirSync(dest)) {
    const target = join(o.home, name);
    if (name === STAGE_DIR) continue;
    try { fsx.lstatSync(target); fsx.rmSync(target, { recursive: true, force: true }); } catch { /* (not there) */ }
    fsx.renameSync(join(dest, name), target);
  }
  fsx.rmSync(base, { recursive: true, force: true });
  return { restored: { snapshot, bytes: total ?? dirBytes(o.home, fsx) } };
}
