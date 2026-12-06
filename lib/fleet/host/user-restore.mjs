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
import { clearKeyUnproven, failWord, handoffOk, parseCredential, stageEngine, takeFile, unstageEngine, SHM_DIR, onTmpfs } from "./user-save.mjs";
import { rescueHomeLinks } from "./home-links.mjs";

export const RESTORE_FILE = "restore.json";
/** How often waiting_for_key is said again (the agent's 120 s liveness counts any restoring line). */
export const WAIT_KEY_MS = 60_000;
export const RESTORE_PROGRESS_MS = 5000;
/** A stale chain is read again this often, for at most STALE_MS, before the start fails as stale_chain. */
export const STALE_RETRY_MS = 5000;
export const STALE_MS = 120_000;
/** The staging directories inside the home (`<STAGE_DIR>-XXXXXX`, one per start, marked by STAGE_MARK inside): the
 * restore writes there, then each entry is moved into place. */
export const STAGE_DIR = ".sagebrush-restore";
export const STAGE_MARK = ".sagebrush-restore-staging";
/** The state directory's record of the staging directories this host made (one empty file per name). */
export const STAGE_RECORDS = "restore-staging";
const STAGE_NAME = /^\.sagebrush-restore-[A-Za-z0-9]{6}$/;
/** Whether a staging directory holds an original a rollback set aside and couldn't put back. */
const holdsOriginals = (p, fsx) => { try { return fsx.readdirSync(join(p, "aside")).length > 0; } catch (e) { return e?.code !== "ENOENT"; } };
/** A file-system error as a restore_failed word: a full disk or quota is no_space. */
const fsWord = (e) => (e?.code === "ENOSPC" || e?.code === "EDQUOT" ? "no_space" : "error");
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
  // (open_failed is a repository that wouldn't open: a wrong key or a store that failed mid-open, which the engine
  //  doesn't tell apart. A wrong key can't be held under a live binding (the key's fp is the binding's), so it's storage)
  if (code === "repository_missing" || code === "snapshot_missing" || code === "config_invalid") return "repo_mismatch";
  if (code === "open_failed") return "storage";
  if (code === "no_space" || code === "quota_exceeded") return "no_space";
  if (code === "destination_refused" || code === "destination_unavailable" || code === "config_missing") return "storage";
  return failWord(code) === "storage" ? "storage" : "error";
}

/** The bytes under `dir` (regular files), for the restore's progress; a file that goes away meanwhile counts 0. Names
 * are walked as their own bytes: a Linux name needn't be UTF-8, and a lossy one would name nothing. */
export function dirBytes(dir, fsx = fs) {
  let n = 0;
  const walk = (dB) => {
    let names = [];
    try { names = fsx.readdirSync(dB, { encoding: "buffer" }); } catch { return; }
    for (const name of names) {
      const p = Buffer.concat([dB, Buffer.from("/"), name]);
      let st;
      try { st = fsx.lstatSync(p); } catch { continue; } // (gone)
      if (st.isDirectory()) walk(p);
      else if (st.isFile()) n += st.size;
    }
  };
  walk(Buffer.from(dir));
  return n;
}

/**
 * The start's restore. o: { s, home, shm, binding (async: the chain's answer), repoKey (sync: the key or null),
 * whenKey (a promise that settles once a key is held), keyNamed (R3, for a key the host holds: async (key) ->
 * { binding } | "stale" | "never" | "ended" | "other", the chain's binding read again at a fresh head; absent for a DEV
 * host's own files), run (the engine, userBackupBinary), say, now, every, clearEvery, sleep, uid, isTmpfs, fsx, cache,
 * staleMs, retryMs }. Returns { code }: 0 after restored (any form), 4 after restore_failed. Every copy of the key it
 * took is zeroed before it returns.
 */
export async function startRestore(o) {
  const owned = [];
  try { return await restoreStart(o, (k) => { if (k instanceof Uint8Array) owned.push(k); return k; }); } finally { for (const k of owned) k.fill(0); }
}

async function restoreStart(o, own) {
  const fsx = o.fsx ?? fs, uid = o.uid ?? process.getuid(), now = o.now ?? Date.now, shm = o.shm ?? SHM_DIR;
  const isTmpfs = o.isTmpfs ?? ((p) => onTmpfs(p, fsx));
  const sleep = o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  const warn = (w) => o.say({ warning: w });
  const failed = (word) => { o.say({ restore_failed: word }); return { code: 4 }; };

  // (1) the chain's binding, at a fresh head: a stale answer is read again, for a bounded time, never acted on
  // (a stale answer is read again, for at most staleMs; a stopped start stops reading)
  const fresh = async (read) => {
    const t0 = now();
    for (;;) {
      let a;
      try { a = await read(); } catch { a = "stale"; }
      if (a !== "stale" || now() - t0 >= (o.staleMs ?? STALE_MS) || o.signal?.aborted) return a;
      await sleep(o.retryMs ?? STALE_RETRY_MS);
      // (no read is started past the bound: the answer is the stale one)
      if (now() - t0 >= (o.staleMs ?? STALE_MS)) return "stale";
    }
  };
  let b = await fresh(() => o.binding());
  if (o.signal?.aborted) return { code: 4, aborted: true };
  if (b === "stale") return failed("stale_chain");
  if (b === "ended") return failed("repo_ended");
  if (b !== "never" && (!b || typeof b !== "object" || !HEX64.test(b.repo_id ?? ""))) return failed("error");

  // (2) the repository key: waited for, never assumed. A new machine waits for it too: a host that serves always holds
  //  the key, so its first stop always makes the repository's first snapshot (sagebrush-gpu #258: never saved:null
  //  after member code ran)
  // (a key that is there but can't be read is a failure, never "no key yet")
  const keyNow = () => { try { return { key: own(o.repoKey()) }; } catch { return { bad: true }; } };
  let k = keyNow();
  if (k.bad) return failed("error");
  if (k.key === null) {
    o.say({ restoring: "waiting_for_key" });
    const again = o.every(() => o.say({ restoring: "waiting_for_key" }), WAIT_KEY_MS);
    try { await o.whenKey(); } finally { o.clearEvery(again); }
    if (o.signal?.aborted) return { code: 4, aborted: true };
    k = keyNow();
    if (k.bad || k.key === null) return failed("error");
  }
  const key = k.key;

  // (R3: with the key held, the chain's binding is read again at a fresh head, and it must name this key: ended is
  //  repo_ended, never bound or naming another key is an error, never a restore with it. A re-key or a rotate while the
  //  key was awaited is the binding from here on; a first bind made meanwhile (the device binds, then puts) leaves a new
  //  machine new. "dev_key": a DEV host's own repo.key, which no binding names)
  let boundWhileWaiting = false;
  if (typeof o.keyNamed === "function") {
    const n = await fresh(() => o.keyNamed(key));
    if (o.signal?.aborted) return { code: 4, aborted: true };
    if (n === "stale") return failed("stale_chain");
    if (n === "ended") return failed("repo_ended");
    if (n !== "dev_key") {
      if (!n || typeof n !== "object" || !n.binding || !HEX64.test(n.binding.repo_id ?? "")) return failed("error");
      if (b !== "never") b = n.binding;
      else boundWhileWaiting = true;
    }
  }

  // (3) restore.json, read when the restore begins (the agent refreshes it while the key is awaited) and deleted
  //  (only from the agent's own handoff directory, checked first: any other is never read from or deleted in)
  let text = null;
  const hs = (() => { try { return fsx.lstatSync(shm); } catch { return null; } })();
  const canon = (p) => { try { return fsx.realpathSync(p); } catch { return p; } };
  const home = canon(o.home), sh = canon(shm);
  if (hs && !handoffOk(hs, { uid, inHome: sh === home || sh.startsWith(`${home.replace(/\/$/, "")}/`) })) { warn("handoff_not_private"); return failed("error"); }
  try { text = takeFile(join(shm, RESTORE_FILE), { uid, fsx }); } catch { return failed("storage"); }
  finally { if (fsx.existsSync(join(shm, RESTORE_FILE))) warn("restore_file_left"); }
  const file = text === null ? null : parseRestoreFile(text);
  // (never bound: an empty home, but only when control recorded no save either. A recorded snapshot under a 'never'
  //  answer is a disagreement: the start fails rather than serve an empty home over it. No file at all is a new machine)
  if (b === "never") {
    if (text !== null && !file) return failed("error");
    if (file && file.snapshot !== null) return failed("repo_mismatch");
    // (bound while the key was awaited, with control's credential: the repository the binding names must be missing or
    //  hold no snapshot, else it isn't a new machine's and the start fails rather than serve an empty home over it)
    if (boundWhileWaiting && file) {
      if (file.cred.expires_at_ms - 30_000 <= now()) return failed("storage");
      let dir = null, info;
      try {
        let staged;
        try { staged = stageEngine({ shm, uid, isTmpfs, fsx, cred: file.cred, key, cache: o.cache, tag: "restore", home }); } catch (e) {
          if (e?.code !== "not_private" && e?.code !== "in_home") throw e;
          warn(e.code === "in_home" ? "staging_in_home" : "staging_not_private_tmpfs");
          return failed("error");
        }
        dir = staged.dir;
        info = await o.run({ op: "repo" }, { ctx: staged.ctx, ms: 300_000, signal: o.signal });
      } catch (e) {
        if (e?.staged && fsx.existsSync(e.staged)) warn("staging_left");
        return failed("error");
      } finally { unstageEngine(dir, { shm, tag: "restore", fsx, warn }); }
      if (o.signal?.aborted) return { code: 4, aborted: true };
      if (info?.ok ? info.value.snapshots !== 0 : info?.code !== "repository_missing") return failed(info?.ok ? "repo_mismatch" : restoreWord(info?.code));
    }
    o.say({ restored: null });
    return { code: 0 };
  }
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
    if (result === null) return { code: 4, aborted: true }; // (the start was stopped: nothing moved in, nothing said)
  } catch (e) {
    if (e?.staged && fsx.existsSync(e.staged)) warn("staging_left");
    result = { restore_failed: "error" };
  } finally {
    unstageEngine(dir, { shm, tag: "restore", fsx, warn });
  }
  // (a restore that opened the repository with the key proves it: a key accepted without that proof is proven now)
  if (result.restored !== undefined) clearKeyUnproven(o.s, key, fsx);
  o.say(result);
  return { code: result.restored !== undefined ? 0 : 4 };
}

/** (4)-(6) the repository checked against the binding, then the recorded snapshot restored (or proven absent). */
async function restoreWith(o, { fsx, now, ctx, binding, snapshot }) {
  const fail = (word) => ({ restore_failed: word });
  // (4) the repository opens with the key, and it is the binding's: its id, read from the config only the key opens
  // (a stopped start says nothing about the repository: each engine call gets the stop, and is checked for it after)
  const info = await o.run({ op: "repo" }, { ctx, ms: 300_000, signal: o.signal });
  if (o.signal?.aborted) return null;
  if (!info.ok) return fail(restoreWord(info.code));
  if (info.value.repo_id !== binding.repo_id) return fail("repo_mismatch");
  // (5) bound, never saved: an empty home only on positive proof (the listing succeeded and counted zero)
  if (snapshot === null) return info.value.snapshots === 0 ? { restored: { snapshot: null, bytes: 0 } } : fail("repo_mismatch");
  // (6) the recorded snapshot, exactly: listed, then restored into a fresh staging directory inside the home
  const list = await o.run({ op: "snapshots" }, { ctx, ms: 300_000, signal: o.signal });
  if (o.signal?.aborted) return null;
  if (!list.ok) return fail(restoreWord(list.code));
  const snap = list.value.snapshots.find((x) => x.id === snapshot);
  if (!snap) return fail("repo_mismatch");
  const source = snap.paths?.[0];
  if (typeof source !== "string" || !source.startsWith("/")) return fail("error");
  // (a staging directory a failed start left is cleared only when the host recorded making it (its name, in the state
  //  directory's restore-staging/) and its mark is inside, and never while it holds a set-aside original (a rollback
  //  that didn't finish): that one is kept, and said. A member's entry of any name, the staging prefix and a file named
  //  as the mark included, is never touched)
  const made = join(o.s, STAGE_RECORDS);
  let records = [];
  try { records = fsx.readdirSync(made); } catch { /* (none) */ }
  for (const n of records) {
    if (!STAGE_NAME.test(n)) continue;
    const p = join(o.home, n);
    const st = (() => { try { return fsx.lstatSync(p); } catch { return null; } })();
    if (st && !(st.isDirectory() && fsx.existsSync(join(p, STAGE_MARK)))) continue; // (not the host's: left, and its record)
    if (st && holdsOriginals(p, fsx)) { o.say({ warning: "restore_originals_kept" }); continue; }
    try { if (st) fsx.rmSync(p, { recursive: true, force: true }); fsx.unlinkSync(join(made, n)); } catch { /* (left) */ }
  }
  let base, dest, digests;
  try {
    base = fsx.mkdtempSync(join(o.home, `${STAGE_DIR}-`));
    fsx.mkdirSync(made, { recursive: true, mode: 0o700 });
    fsx.writeFileSync(join(made, base.slice(base.lastIndexOf("/") + 1)), "");
    fsx.writeFileSync(join(base, STAGE_MARK), "");
    dest = join(base, "home");
    digests = join(base, "digests.json");
    fsx.mkdirSync(dest, { mode: 0o700 });
  } catch (e) { return fail(fsWord(e)); }
  const total = snap.summary?.total_bytes_processed ?? null;
  const tick = o.every(() => o.say({ restoring: { done_bytes: dirBytes(dest, fsx), total_bytes: total } }), RESTORE_PROGRESS_MS);
  let r;
  try {
    r = await o.run({ op: "restore", snapshot, path: source.replace(/^\/+/, ""), dest, digests }, { ctx, ms: 7 * 24 * 3_600_000, signal: o.signal });
  } finally { o.clearEvery(tick); }
  const dropBase = () => {
    try { fsx.rmSync(base, { recursive: true, force: true }); fsx.unlinkSync(join(made, base.slice(base.lastIndexOf("/") + 1))); } catch { /* (the next start clears it) */ }
  };
  if (o.signal?.aborted) { dropBase(); return null; }
  if (!r.ok) { dropBase(); return fail(restoreWord(r.code)); }
  const bytes = total ?? dirBytes(dest, fsx);
  // (7) every restored entry moved into the home, by its name's own bytes (a Linux name needn't be UTF-8), as one step:
  //  a fresh pod's entry of the same name is set aside first, and any failure puts every entry back as it was (the
  //  restored ones to staging, the set-aside ones home, the directories it made removed), so the home is either all
  //  restored or as it was. The host's own state directory and cache are never replaced or touched, and a directory
  //  above either is merged into, never replaced (~/.local holds ~/.local/state/sagebrush: the host's identity and lock)
  const B = (p) => Buffer.from(p), at = (dirB, nameB) => Buffer.concat([dirB, B("/"), nameB]);
  const real = (p) => { try { return fsx.realpathSync(p); } catch { return p; } };
  const homeB = B(real(o.home)), destB = B(dest), asideB = B(join(base, "aside"));
  // (each kept path both as it resolves and as configured, the latter read under the real home: a link above the state
  //  directory (~/.local -> elsewhere) is then a non-directory above it, so the restore fails and rolls back rather than
  //  replace the link and leave the configured state and lock paths pointing into the restored home)
  const homeLit = o.home.replace(/\/+$/, "");
  const asConfigured = (p) => (p.startsWith(`${homeLit}/`) ? `${real(o.home)}${p.slice(homeLit.length)}` : p);
  const kept = [o.s, o.cache].filter(Boolean).flatMap((p) => [B(real(p)), B(asConfigured(p))]);
  const isKept = (pB) => kept.some((k) => k.equals(pB));
  const above = (pB) => kept.some((k) => k.length > pB.length + 1 && k.subarray(0, pB.length + 1).equals(Buffer.concat([pB, B("/")])));
  const lst = (p) => { try { return fsx.lstatSync(p); } catch { return null; } };
  const done = [];
  let asides = 0;
  const moveInto = (fromDirB, toDirB) => {
    for (const name of fsx.readdirSync(fromDirB, { encoding: "buffer" })) {
      if (o.signal?.aborted) throw Object.assign(new Error("stopped"), { code: "aborted" });
      const from = at(fromDirB, name), target = at(toDirB, name);
      if (target.equals(B(base))) throw new Error("a restored entry named as the staging directory");
      if (isKept(target)) continue; // (the host's own: never replaced; the snapshot leaves it out anyway)
      if (above(target)) {
        // (a directory above the host's state: merged into, entry by entry)
        if (!lst(from)?.isDirectory()) throw new Error("a restored non-directory above the host's state");
        const t = lst(target);
        if (t && !t.isDirectory()) throw new Error("a non-directory above the host's state");
        if (!t) { fsx.mkdirSync(target, { mode: 0o700 }); done.push({ made: target }); }
        moveInto(from, target);
        continue;
      }
      const step = { from, target, aside: null, installed: false };
      done.push(step);
      if (lst(target)) { step.aside = at(asideB, B(String(asides++))); fsx.renameSync(target, step.aside); }
      fsx.renameSync(from, target);
      step.installed = true;
    }
  };
  try {
    fsx.mkdirSync(asideB, { mode: 0o700 });
    moveInto(destB, homeB);
  } catch (e) {
    let undone = true;
    for (const step of done.reverse()) {
      try {
        if (step.made) { fsx.rmdirSync(step.made); continue; }
        if (step.installed) fsx.renameSync(step.target, step.from);
        if (step.aside) fsx.renameSync(step.aside, step.target);
      } catch { undone = false; }
    }
    // (rolled back: staging goes; not rolled back, it holds the set-aside originals and is kept, and said)
    if (undone) dropBase(); else o.say({ warning: "restore_rollback_incomplete" });
    if (e?.code === "aborted") return null;
    return fail(fsWord(e));
  }
  dropBase();
  // (8) GPU layout C: a real ~/local from a snapshot saved before layout C is set aside (kept) and our link put back,
  //  before the host serves; anything it can't do safely fails the restore, so nothing is saved over the member's work
  let saved;
  const keptPaths = [o.s, o.cache].filter(Boolean).flatMap((p) => [real(p), asConfigured(p)]);
  try { saved = rescueHomeLinks({ home: real(o.home), links: o.homeLinks ?? [], kept: keptPaths, now, fsx }); } catch (e) {
    o.say({ warning: "home_link_rescue_failed", ...Object.fromEntries(Object.entries(e?.saved ?? {}).map(([n, v]) => [`${n}_saved`, v])) });
    return fail("error");
  }
  return { restored: { snapshot, bytes, ...Object.fromEntries(Object.entries(saved).map(([n, v]) => [`${n}_saved`, v])) } };
}
