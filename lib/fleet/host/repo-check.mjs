// The user-mode host's repository check for a repository-key put (plans/repo-key-op.md, the put's last K1 check, "the
// repo opens with it"), hub.checkRepo(key, { repo_id }) -> "ok" | "empty" | "mismatch", or a throw (the put says busy).
// RULING B (Dec 4, with the security review's K1-K4), for the pilot:
// - The check needs a storage credential, and the host holds one only while a start waits for its key: restore.json in
//   the agent's handoff directory. It is PEEKED (the same checks as the restore's own read, never deleted: the restore
//   still takes it) and the engine's `repo` op opens the repository with the put's key, as its rustic password
//   (base64url, ../core/repo-ids.mjs, ruling G2), and its id is checked against the binding's derived id (ruling G1).
// - With no restore.json (a re-key put to a serving host) the answer is "ok" on the binding and key_fp alone, and the
//   key is recorded as UNPROVEN (<state>/repo-key-unproven) until a save or restore succeeds with it; a save that fails
//   to open the repository meanwhile says save_failed:"repo_key_unproven" (K3), and the pod is held.
// - The engine's answers: the binding's id -> "ok" (unless control recorded a save and the repository holds none:
//   "mismatch"); another id -> "mismatch"; repository_missing -> "empty" ONLY when control recorded no save
//   (restore.json's snapshot null), else "mismatch" (K4); anything else (a wrong key and a failed store look alike to
//   the engine) throws, and after REPO_OPEN_CAP such failures in a row the throw carries code repo_open_failed and the
//   host says so once (K2), so a put never reads as busy without end.
// K1 (key_fp computed from the received key, compared with the binding) is the put's own check, made before this one.

import * as fs from "node:fs";
import { join } from "node:path";
import { clearKeyUnproven, handoffOk, markKeyUnproven, stageEngine, unstageEngine, SHM_DIR, onTmpfs } from "./user-save.mjs";
import { RESTORE_FILE, parseRestoreFile } from "./user-restore.mjs";
import { REPO_ID, REPO_KEY_BYTES, repoEngineId } from "../core/repo-ids.mjs";

/** Consecutive open failures after which a check says repo_open_failed rather than busy (K2). */
export const REPO_OPEN_CAP = 3;
const FILE_MAX = 64 * 1024;

/**
 * A private file of this user's, read and left in place: as takeFile's checks, without the delete. Null if absent.
 * Throws code "invalid" for a file that isn't this user's private regular file (a link, a FIFO, another owner or mode,
 * too large), and code "io" for an I/O failure reading one (EIO and the like): that proves nothing about the file, so
 * the caller counts it as a failure, never as a bad input.
 */
export function peekFile(path, { uid = process.getuid(), fsx = fs } = {}) {
  const invalid = (why) => Object.assign(new Error(why), { code: "invalid" });
  let fd;
  try { fd = fsx.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); } catch (e) {
    if (e?.code === "ENOENT") return null;
    if (e?.code === "ELOOP" || e?.code === "ENXIO" || e?.code === "EISDIR") throw invalid("not a private file");
    throw Object.assign(new Error("unreadable"), { code: "io" });
  }
  try {
    const st = fsx.fstatSync(fd);
    if (!st.isFile() || st.uid !== uid || (st.mode & 0o077) !== 0 || st.size > FILE_MAX) throw invalid("not a private file");
    try { return fsx.readFileSync(fd, "utf8"); } catch { throw Object.assign(new Error("unreadable"), { code: "io" }); }
  } finally { fsx.closeSync(fd); }
}

const fail = (code, msg) => Object.assign(new Error(msg ?? code), { code });

/**
 * A checker for hub.checkRepo. o: { s, home, shm, uid, fsx, isTmpfs, cache, run (userBackupBinary's), say, now,
 * ms (the engine call's bound) }. The returned function keeps the consecutive-failure count.
 */
export function repoChecker(o) {
  const fsx = o.fsx ?? fs, uid = o.uid ?? process.getuid(), shm = o.shm ?? SHM_DIR, now = o.now ?? Date.now;
  const isTmpfs = o.isTmpfs ?? ((p) => onTmpfs(p, fsx));
  const warn = (w) => o.say({ warning: w });
  // (every failure that isn't a bad input counts toward the cap (K2): an open that fails, an expired credential, a
  //  handoff directory that can't be looked at, an engine call that throws. Past the cap it is never busy again)
  let failures = 0;
  const failed = (why) => {
    failures++;
    if (failures < REPO_OPEN_CAP) return fail("busy", why);
    if (failures === REPO_OPEN_CAP) o.say({ repo_key: "repo_open_failed" });
    return fail("repo_open_failed", why);
  };
  return async (key, args) => {
    // (exactly the put handler's shapes: a 32-byte key (the spec refuses any other before rustic sees it), and the
    //  binding's repo_id as a string of its own grammar. Anything else is a bad input, never a pass)
    if (!(key instanceof Uint8Array) || key.length !== REPO_KEY_BYTES) throw fail("invalid", "no key");
    const repo_id = args?.repo_id;
    if (typeof repo_id !== "string" || !REPO_ID.test(repo_id)) throw fail("invalid", "no repo_id");
    // (the handoff directory, as the restore checks it: anything else is never read from; one that can't be looked
    //  at proves nothing, so it is a failure, never "no credential")
    const canon = (p) => { try { return fsx.realpathSync(p); } catch { return p; } };
    const home = canon(o.home), sh = canon(shm);
    let hs = null;
    try { hs = fsx.lstatSync(shm); } catch (e) { if (e?.code !== "ENOENT") throw failed("handoff unreadable"); }
    if (hs && !handoffOk(hs, { uid, inHome: sh === home || sh.startsWith(`${home.replace(/\/$/, "")}/`) })) { warn("handoff_not_private"); throw fail("invalid", "handoff"); }
    let text = null;
    // (a handoff file that can't be read for an I/O reason is a counted failure; one that isn't a private file, invalid)
    if (hs) { try { text = peekFile(join(shm, RESTORE_FILE), { uid, fsx }); } catch (e) { throw e?.code === "invalid" ? fail("invalid", "restore.json") : failed("handoff unreadable"); } }
    // (no credential held: a re-key to a serving host. Accepted on the binding alone, and THIS key recorded as unproven)
    // (and a mark that can't be written (a full disk) is a counted failure: never "ok" without the record)
    if (text === null) { try { markKeyUnproven(o.s, key, fsx); } catch { throw failed("unproven mark"); } return "ok"; }
    const file = parseRestoreFile(text);
    if (!file) throw fail("invalid", "restore.json");
    if (file.cred.expires_at_ms - 30_000 <= now()) throw failed("credential expired");
    let dir = null, r;
    try {
      let staged;
      try { staged = stageEngine({ shm, uid, isTmpfs, fsx, cred: file.cred, key, cache: o.cache, tag: "check", home }); } catch (e) {
        // (a staging write that failed and whose cleanup failed too leaves a key behind: said, as the save says it)
        if (e?.staged && fsx.existsSync(e.staged)) warn("staging_left");
        throw failed("staging");
      }
      dir = staged.dir;
      try { r = await o.run({ op: "repo" }, { ctx: staged.ctx, ms: o.ms ?? 120_000 }); } catch { throw failed("engine"); }
    } finally { unstageEngine(dir, { shm, tag: "check", fsx, warn }); }
    if (r?.ok) {
      failures = 0;
      if (r.value?.repo_id !== await repoEngineId(repo_id)) return "mismatch";
      // (control recorded a save, yet the repository holds none: not this machine's repository)
      if (file.snapshot !== null && r.value.snapshots === 0) return "mismatch";
      clearKeyUnproven(o.s, key, fsx);
      return "ok";
    }
    if (r?.code === "repository_missing") { failures = 0; return file.snapshot === null ? "empty" : "mismatch"; }
    throw failed("the repository didn't open");
  };
}
