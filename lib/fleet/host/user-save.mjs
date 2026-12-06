// The user-mode host's stop-and-save (plans/host-stop-save-protocol.md, G3b): on SIGTERM, once the drain has stopped
// every turn and engine, the home is saved to the machine's repository and the end is said on stderr, one line:
//   {"v":1,"saving":{"done_bytes":N,"total_bytes":null}}  every 5 s while it runs;
//   then exactly one of {"v":1,"saved":{snapshot,bytes,uploaded_bytes,uploads_peak}} (exit 0),
//   {"v":1,"save_failed":"<over_quota|storage|no_key|repo_key_unproven|error>"} (exit 4), or {"v":1,"saved":null} (exit 0).
// `saved:null` only when there is truly nothing to save with: an unpaired host, or no repository key. With a key, a
// stop always saves, an unchanged home too (the engine never skips an unchanged tree), and the first save of a repo
// initializes it; a failure then is save_failed, never saved:null (control bills a failed first save as a hold).
// The stop file (<state>/stop.json, the agent's, 0600) and the save credential (/dev/shm/sagebrush-host/save.json,
// tmpfs) are read once here and deleted. The credential never reaches a disk: the engine's own files (its dest.json,
// the key, the credential) are written to a 0700 directory on the same tmpfs, removed when the save ends.
// The repository key: the device-to-host handoff isn't built yet (the host channel's repo-key op, with the key sealed
// to the host). Until then a DEV host may read it from <state>/repo.key, only with host.json's dev_repo_key on and only when
// the host's audience is the dev one; a PROD host never reads that file.

import * as fs from "node:fs";
import { createHash } from "node:crypto";
import { unb64 } from "../core/bytes.mjs";
import { REPO_KEY_BYTES, repoPassword } from "../core/repo-ids.mjs";
import { join } from "node:path";
import { DEV_AUD } from "./listener.mjs";
import { isId } from "../index.mjs";
import { excludeOk } from "./backup-binary.mjs";

export const SHM_DIR = "/dev/shm/sagebrush-host";
export const STOP_FILE = "stop.json";
export const SAVE_FILE = "save.json";
export const DEV_KEY_FILE = "repo.key";
/** How often a save's progress is said; the engine reports about once a second. */
export const SAVE_PROGRESS_MS = 5000;
/** A missing stop file's deadline: an hour from the SIGTERM. */
export const DEFAULT_STOP_MS = 3_600_000;
export const DEFAULT_UPLOADS = 16;
/** The engine stops this long before the stop's deadline, so the host can say the end before the agent's KILL. */
const REPORT_MARGIN_MS = 5000;
/** A credential is used only until this long before its expiry. */
const EXPIRY_MARGIN_MS = 30_000;
const FILE_MAX = 64 * 1024;
/** An ISO 8601 instant with its offset (`2026-12-04T01:00:00Z`, `...+01:00`, fractions allowed): no other date form. */
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
/** tmpfs's filesystem magic (statfs f_type): the save's credential files go nowhere else. */
const TMPFS_MAGIC = 0x01021994;
/** A path the engine may exclude literally: no glob metacharacter and no comma (the request's list separator). */
const LITERAL = /^[^*?[\]{}\\!,]+$/;
/** The bytes host.json's backup_exclude entries may take in a save's request (as JSON), of the binary's 64 KiB. */
export const HOME_EXCLUDE_BYTES = 16 * 1024;
/** The agent CLIs' folders in the install cache (tool-fetch.mjs toolCacheRoot, codex-fetch.mjs cacheRoot). */
const TOOL_CACHES = ["claude", "codex", "opencode"];
/** What the installer puts in a tool's folder (tool-fetch.mjs ensurePinned): a release `<version>-<platform>`, one
 *  moved aside (`.bad-<hex>`), or a download in progress (`.fetch-<random>`). Nothing else there is left out. */
const INSTALLED = /^(?:\d+\.\d+\.\d+-(?:linux|darwin|win32)-(?:x64|arm64)(?:\.bad-[0-9a-f]{8})?|\.fetch-[A-Za-z0-9]{6})$/;
const CRED_KEYS = ["v", "endpoint", "bucket", "prefix", "access_key_id", "secret_access_key", "session_token", "expires_at"];

const exactKeys = (o, keys) => o !== null && typeof o === "object" && !Array.isArray(o) && Object.keys(o).sort().join(",") === [...keys].sort().join(",");
const text = (v, max = 4096) => typeof v === "string" && v.length > 0 && v.length <= max && !/[\0\n\r]/.test(v);

/**
 * One small file of this user's, read once and deleted: a regular file, not a link, owned by `uid` with no group or
 * other bits. Returns its text, or null when there is none; throws (code "invalid") for anything else, after deleting.
 */
export function takeFile(path, { uid = process.getuid(), fsx = fs } = {}) {
  let fd;
  // (O_NONBLOCK: a FIFO in its place opens at once and is refused by its type, never waits for a writer)
  try { fd = fsx.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); } catch (e) {
    if (e?.code === "ENOENT") return null;
    try { fsx.unlinkSync(path); } catch { /* (gone, or not ours to remove) */ }
    throw Object.assign(new Error("unreadable"), { code: "invalid" });
  }
  try {
    const st = fsx.fstatSync(fd);
    if (!st.isFile() || st.uid !== uid || (st.mode & 0o077) !== 0 || st.size > FILE_MAX) throw Object.assign(new Error("not a private file"), { code: "invalid" });
    return fsx.readFileSync(fd, "utf8");
  } finally {
    fsx.closeSync(fd);
    try { fsx.unlinkSync(path); } catch { /* (already gone) */ }
  }
}

/** stop.json's content: { deadline_at_ms, uploads, inflight_mib }, each checked; anything else is null. */
export function parseStop(t) {
  let j;
  try { j = JSON.parse(t); } catch { return null; }
  if (!exactKeys(j, ["v", "stop"]) || j.v !== 1 || j.stop === null || typeof j.stop !== "object" || Array.isArray(j.stop)) return null;
  const s = j.stop, keys = Object.keys(s);
  if (!keys.includes("deadline_at_ms") || !keys.every((k) => ["deadline_at_ms", "uploads", "inflight_mib"].includes(k))) return null;
  if (!Number.isSafeInteger(s.deadline_at_ms) || s.deadline_at_ms <= 0) return null;
  if (Object.hasOwn(s, "uploads") && !(Number.isSafeInteger(s.uploads) && s.uploads >= 1 && s.uploads <= 32)) return null;
  if (Object.hasOwn(s, "inflight_mib") && !(Number.isSafeInteger(s.inflight_mib) && s.inflight_mib >= 64 && s.inflight_mib <= 1024)) return null;
  return { deadline_at_ms: s.deadline_at_ms, uploads: s.uploads ?? DEFAULT_UPLOADS, inflight_mib: s.inflight_mib ?? null };
}

/** Control's storage prefix, exactly (sagebrush-gpu: api storagePrefix, the pod agent's PREFIX_RE): always ending in "/". */
export const CONTROL_PREFIX = /^p\/prj_[0-9abcdefghjkmnpqrstvwxyz]{20}\/m\/mbr_[0-9abcdefghjkmnpqrstvwxyz]{20}\/mch_[0-9abcdefghjkmnpqrstvwxyz]{20}\/$/;

/**
 * The key prefix as the engine takes it, from control's (security review P1-P3): control's exact shape first, its
 * trailing "/" included, else null (refused, never repaired); then that one "/" dropped, as the engine refuses it
 * (backup/src/config.rs check_prefix). The engine joins with "/" (<prefix>/data/...), so its keys are byte for byte
 * the credential's scope (<prefix>data/..., ...), never wider.
 */
export function enginePrefix(p) {
  if (typeof p !== "string" || !CONTROL_PREFIX.test(p)) return null;
  return p.slice(0, -1);
}

/**
 * save.json's content, the adopted STS credential (protocol (3)), exactly; its expiry in epoch ms. Null otherwise. Its
 * prefix is returned as the engine takes it (enginePrefix): one that can't be is no credential, so nothing runs on it.
 */
export function parseCredential(t) {
  let j;
  try { j = JSON.parse(t); } catch { return null; }
  if (!exactKeys(j, CRED_KEYS) || j.v !== 1) return null;
  if (!text(j.endpoint, 512) || !j.endpoint.startsWith("https://") || !text(j.bucket, 63) || !text(j.prefix, 1024)) return null;
  const prefix = enginePrefix(j.prefix);
  if (prefix === null) return null;
  if (![j.access_key_id, j.secret_access_key, j.session_token].every((x) => text(x, 8192) && /^[\x21-\x7e]+$/.test(x))) return null;
  const exp = typeof j.expires_at === "number" ? j.expires_at
    : typeof j.expires_at === "string" && ISO_INSTANT.test(j.expires_at) ? Date.parse(j.expires_at) : NaN;
  if (!Number.isSafeInteger(exp) || exp <= 0) return null;
  return { endpoint: j.endpoint, bucket: j.bucket, prefix, access_key_id: j.access_key_id, secret_access_key: j.secret_access_key,
    session_token: j.session_token, expires_at_ms: exp };
}

/** The state directory's marks of repository keys accepted without the open proof (repo-check.mjs, ruling B K3): one
 * file per key, named by a hash of the key's 32 bytes (the one form the check, the save and the restore all hold a key
 * in; never the key itself), set when a put is accepted with no credential to check it and cleared only by a check,
 * save or restore that succeeds with THAT key. */
export const UNPROVEN_DIR = "repo-key-unproven";
export const keyTag = (key) => {
  if (!(key instanceof Uint8Array) || key.length !== REPO_KEY_BYTES) throw new TypeError("keyTag: a 32-byte repository key");
  return createHash("sha256").update("sagebrush.repo-key-unproven.v1\n").update(key).digest("hex");
};
export const keyUnproven = (s, key, fsx = fs) => key != null && fsx.existsSync(join(s, UNPROVEN_DIR, keyTag(key)));
export function markKeyUnproven(s, key, fsx = fs) {
  const tag = keyTag(key); // (a key in any other form is refused before anything is written)
  fsx.mkdirSync(join(s, UNPROVEN_DIR), { recursive: true, mode: 0o700 });
  fsx.writeFileSync(join(s, UNPROVEN_DIR, tag), "", { mode: 0o600 });
}
export function clearKeyUnproven(s, key, fsx = fs) { if (key == null) return; try { fsx.unlinkSync(join(s, UNPROVEN_DIR, keyTag(key))); } catch { /* (none) */ } }

/** An engine error code as the protocol's save_failed word. */
export function failWord(code) {
  if (code === "quota_exceeded") return "over_quota";
  if (["destination_refused", "destination_unavailable", "open_failed", "init_failed", "repository_missing", "config_invalid", "config_missing"].includes(code)) return "storage";
  return "error";
}

/**
 * The repository key a stop saves with, or null (no key: saved:null). `pin`: the host's pinned record (null unpaired);
 * `devRepoKey`: host.json's dev_repo_key. Only a dev-audience host with that key on reads <state>/repo.key. Only a
 * key file that isn't there is "no key": one there but unreadable (an I/O error, not a private file, empty) throws
 * (code key_unreadable), so the stop says save_failed, never that there was nothing to save.
 */
export function repoKey({ s, pin, devRepoKey, uid, fsx = fs, warn = () => {} }) {
  if (!pin || devRepoKey !== true) return null;
  if (pin.aud !== DEV_AUD) { warn("dev_repo_key_refused"); return null; }
  const p = join(s, DEV_KEY_FILE);
  const unreadable = () => { warn("dev_repo_key_unreadable"); return Object.assign(new Error("the repository key can't be read"), { code: "key_unreadable" }); };
  let fd;
  try { fd = fsx.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); } catch (e) {
    if (e?.code === "ENOENT") return null;
    throw unreadable();
  }
  try {
    const st = fsx.fstatSync(fd);
    if (!st.isFile() || st.uid !== uid || (st.mode & 0o077) !== 0 || st.size > 4096) throw unreadable();
    let k;
    try { k = fsx.readFileSync(fd, "utf8").split("\n")[0]; } catch { throw unreadable(); }
    // (the file holds the key as its rustic password, base64url of the 32 bytes; read once into the bytes, the one form
    //  a key is held in from here on: anything else isn't a key)
    try { return unb64(k, REPO_KEY_BYTES); } catch { throw unreadable(); }
  } finally { fsx.closeSync(fd); }
}

/** Whether `p` is on a tmpfs (statfs). */
export function onTmpfs(p, fsx = fs) {
  try { return fsx.statfsSync(p).type === TMPFS_MAGIC; } catch { return false; }
}

/**
 * The engine's files for one call, staged where nothing secret reaches a disk: a fresh 0700 directory
 * (`<shm>/<tag>-XXXXXX`) holding `state/` (dest.json, region auto; host.key) and `secrets/` (the credential). The
 * handoff directory `shm` must be this user's own real directory (not a link), 0700, on a tmpfs, or nothing is
 * written: throws { code: "not_private" }. Returns { dir, ctx: { state, secrets, cache } }.
 */
export function stageEngine({ shm, uid, isTmpfs, fsx = fs, cred, key, cache, tag, home = null }) {
  fsx.mkdirSync(shm, { recursive: true, mode: 0o700 });
  const st = fsx.lstatSync(shm);
  if (!st.isDirectory() || st.uid !== uid || (st.mode & 0o077) !== 0 || !isTmpfs(shm)) throw Object.assign(new Error("staging"), { code: "not_private" });
  // (never inside the home (canonical) a save reads or a restore writes: the staged key and credential would be in it)
  if (home) {
    let real = shm;
    try { real = fsx.realpathSync(shm); } catch { /* (as given) */ }
    if (real === home || real.startsWith(`${home.replace(/\/$/, "")}/`)) throw Object.assign(new Error("staging in the home"), { code: "in_home" });
  }
  const dir = fsx.mkdtempSync(join(shm, `${tag}-`));
  if (!dir.startsWith(`${shm}/${tag}-`)) throw new Error("tmp");
  // (a write that fails part way removes what it wrote: no key or credential is left staged behind a failure)
  try {
    const state = join(dir, "state"), secrets = join(dir, "secrets");
    fsx.mkdirSync(state, { mode: 0o700 });
    fsx.mkdirSync(secrets, { mode: 0o700 });
    const put = (p, body) => fsx.writeFileSync(p, body, { mode: 0o600, flag: "wx" });
    put(join(state, "dest.json"), JSON.stringify({ type: "s3", endpoint: cred.endpoint, bucket: cred.bucket, prefix: cred.prefix, region: "auto", credential: { secret: "dest" } }));
    // (the key's bytes become its rustic password here only: core/repo-ids.mjs, ruling G2)
    put(join(state, "host.key"), `${repoPassword(key)}\n`);
    put(join(secrets, "dest"), JSON.stringify({ access_key_id: cred.access_key_id, secret_access_key: cred.secret_access_key, session_token: cred.session_token }));
    return { dir, ctx: { state, secrets, cache } };
  } catch (e) {
    try { fsx.rmSync(dir, { recursive: true, force: true }); } catch { /* (said by the caller's check) */ }
    throw Object.assign(e, { staged: dir });
  }
}

/** The staged directory removed, and proven gone; one left behind is said (`staging_left`). */
export function unstageEngine(dir, { shm, tag, fsx = fs, warn }) {
  if (!dir || !dir.startsWith(`${shm}/${tag}-`)) return;
  try { fsx.rmSync(dir, { recursive: true, force: true }); } catch { /* (checked below) */ }
  if (fsx.existsSync(dir)) warn("staging_left");
}

/** The agent's handoff directory, by its lstat: this user's own real directory (not a link), private, not in the home. */
export const handoffOk = (st, { uid, inHome }) => st.isDirectory() && st.uid === uid && (st.mode & 0o077) === 0 && !inHome;

/** The bound on a held key's binding re-read before a save (R3), within the stop's own deadline, whichever is earlier. */
export const KEY_CHECK_MS = 30_000;

/**
 * The stop's save. o: { s (state dir), home, pin, host (this host's id: every snapshot it saves is tagged
 * `sagebrush.host=<id>`, so a restore can tell whose save it is), heldKey (the key the host holds, put over the repokey
 * stream: hub.repoKey(), a copy or null), keyNamed (R3 for a held key: hub.keyNamed), devRepoKey, run (the engine:
 * (req, { ctx, ms, onProgress }) => runBackupOp's result), say, now, every, clearEvery, uid, shm (SHM_DIR), cache (the
 * engine's cache dir), homeExcludes (host.json's backup_exclude: "~/<path>" each, left out of the snapshot by literal
 * path), isTmpfs (onTmpfs; a test seam), fsx }. Returns { code }: 0 after saved or saved:null, 4 after
 * save_failed. Every copy of the key it took is zeroed before it returns.
 */
export async function stopSave(o) {
  const owned = [];
  try { return await saveWith(o, (k) => { if (k instanceof Uint8Array) owned.push(k); return k; }); } finally { for (const k of owned) k.fill(0); }
}

async function saveWith(o, own) {
  const fsx = o.fsx ?? fs, uid = o.uid ?? process.getuid(), now = o.now ?? Date.now, shm = o.shm ?? SHM_DIR;
  const isTmpfs = o.isTmpfs ?? ((p) => onTmpfs(p, fsx));
  const warn = (w) => o.say({ warning: w });
  // (an input this save read and couldn't delete is said: a credential left behind is worth knowing about)
  const take = (path, left) => {
    try { return takeFile(path, { uid, fsx }); } finally { if (fsx.existsSync(path)) warn(left); }
  };
  // (the stop file first, always read and deleted, whatever comes next)
  let stop = null, stopFile = "missing";
  try {
    const t = take(join(o.s, STOP_FILE), "stop_file_left");
    if (t !== null) { stop = parseStop(t); stopFile = stop ? null : "invalid"; }
  } catch { stopFile = "invalid"; }
  // (every path is compared, excluded and saved as its canonical one (realpath): a home that is a link, or a state
  //  directory reached through one, is still seen inside it)
  const canon = (p) => { try { return fsx.realpathSync(p); } catch { return p; } };
  const home = canon(o.home);
  const inHome = (p) => p && (p === home || p.startsWith(`${home.replace(/\/$/, "")}/`));
  // (the handoff directory is checked before anything in it is read or deleted: only this user's own real (not a link),
  //  private directory is the agent's handoff; any other is never touched, so no file of the member's goes)
  let credText = null, credBad = false;
  const hs = (() => { try { return fsx.lstatSync(shm); } catch { return null; } })();
  const handoffBad = hs !== null && !handoffOk(hs, { uid, inHome: inHome(canon(shm)) });
  if (handoffBad) warn("handoff_not_private");
  else if (hs) { try { credText = take(join(shm, SAVE_FILE), "save_file_left"); } catch { credBad = true; } }
  const tag = stopFile ? { stop_file: stopFile } : {};
  const failed = (word) => ({ line: { save_failed: word, ...tag }, code: 4 });
  // (a paired host whose config couldn't be read at the stop can't tell whether it should save: a failure, never
  //  "nothing to save")
  if (o.configError && o.pin && o.restored !== false) { o.say({ save_failed: "error", ...tag }); return { code: 4 }; }
  let key = null, held = false;
  // (a start whose restore didn't complete holds nothing to save: a partly restored home never goes over its snapshot.
  //  The key is the one the host holds (the repokey stream's); a DEV host's repo.key only when it holds none)
  try {
    if (o.restored !== false) {
      key = own(typeof o.heldKey === "function" ? o.heldKey() : null);
      held = key !== null;
      if (!held) key = own(repoKey({ s: o.s, pin: o.pin, devRepoKey: o.devRepoKey, uid, fsx, warn }));
    }
  } catch { o.say({ save_failed: "error", ...tag }); return { code: 4 }; }
  // (a save-only run, a held retry, has a held pod behind it: no key is a failure there, never "nothing to save")
  if (key === null && o.saveOnly) { o.say({ save_failed: "no_key", ...tag }); return { code: 4 }; }
  if (key === null) { o.say({ saved: null, ...tag }); return { code: 0 }; }
  const end1 = (r) => { o.say(r.line); return { code: r.code }; };
  if (handoffBad) return end1(failed("error"));
  const cred = credBad || credText === null ? null : parseCredential(credText);
  if (!cred) return end1(failed("storage"));
  // (the engine ends by the earlier of the stop's deadline, less the margin to say the end, and the credential's expiry,
  //  less its margin)
  const t0 = now();
  const end = Math.min((stop ? stop.deadline_at_ms : t0 + DEFAULT_STOP_MS) - REPORT_MARGIN_MS, cred.expires_at_ms - EXPIRY_MARGIN_MS);
  const timeLeft = () => end - now() >= 1000;
  if (!timeLeft()) return end1(failed(cred.expires_at_ms - EXPIRY_MARGIN_MS <= t0 + 1000 ? "storage" : "error"));
  // (the state directory, the engine's cache and the agent CLIs' install cache (installed on first use, never saved
  //  and restored: re-fetched instead), when they are inside the home, are left out of its snapshot, by their literal
  //  paths: one that can't be named literally (a glob character or a comma in it) fails the save rather than risk
  //  excluding the member's own files or saving the host's identity)
  const excludes = [o.s, o.cache].filter(Boolean).map(canon).filter(inHome);
  if (!excludes.every((p) => LITERAL.test(p))) { warn("state_path_unexcludable"); return end1(failed("error")); }
  // (host.json's backup_exclude, "~/<path>" each (GPU layout C: ~/local, ~/.cache, ~/team, ~/project): named by their
  //  LITERAL paths below the home, never canonicalised. realpath(~/local) is outside the home, and a real directory a
  //  member put where the link was must still be left out. One the request can't carry is saved rather than fail the
  //  save: it costs size only. That is one that can't be named literally (the home's own path has a glob character or
  //  a comma), one the request refuses (longer than 256, a newline), or one past HOME_EXCLUDE_BYTES, which keeps the
  //  request well inside the binary's 64 KiB)
  let budget = HOME_EXCLUDE_BYTES;
  for (const rel of Array.isArray(o.homeExcludes) ? o.homeExcludes : []) {
    const e = `${home.replace(/\/$/, "")}/${rel.slice(2)}`;
    const bytes = Buffer.byteLength(JSON.stringify(e)) + 1;
    if (!LITERAL.test(e) || !excludeOk(e)) { warn("home_exclude_unexcludable"); continue; }
    if (bytes > budget) { warn("home_exclude_over_budget"); continue; }
    budget -= bytes;
    excludes.push(e);
  }
  // (the CLI install cache: in each tool's own folder (sagebrush-agent/<tool>), as the installer makes it (a real
  //  directory of this user's, private, reached through no link below the home: a link to the member's own files
  //  would leave them out), only the entries the installer names (INSTALLED), each a real directory; never the folders
  //  themselves, nor anything else in them. Any other, or one that can't be named literally, is saved rather than fail
  //  the save: it costs size only)
  if (o.toolCache && typeof o.home === "string") {
    for (const tool of TOOL_CACHES) {
      const p = join(o.toolCache, tool);
      const below = p.startsWith(`${o.home.replace(/\/$/, "")}/`) ? p.slice(o.home.replace(/\/$/, "").length) : null;
      let st = null;
      try { st = fsx.lstatSync(p); } catch { continue; }
      const own = st.isDirectory() && st.uid === uid && !(st.mode & 0o077);
      if (!own || below === null || canon(p) !== `${home.replace(/\/$/, "")}${below}`) continue;
      let names = [];
      try { names = fsx.readdirSync(p); } catch { continue; }
      for (const n of names.filter((x) => INSTALLED.test(x)).sort()) {
        const e = join(canon(p), n);
        try { if (!fsx.lstatSync(e).isDirectory()) continue; } catch { continue; }
        if (LITERAL.test(e)) excludes.push(e); else warn("tool_cache_unexcludable");
      }
    }
  }
  // (R3: a held key is saved with only while the chain's binding, read again now at a fresh head, still names it: a
  //  binding that ended or names another key is no_key (no save with it); a read that can't complete in time, error)
  if (held) {
    let named = "stale", t;
    const bound = new Promise((r) => { t = setTimeout(() => r("stale"), Math.max(1, Math.min(KEY_CHECK_MS, end - now() - 1000))); });
    try {
      if (typeof o.keyNamed === "function") named = await Promise.race([Promise.resolve().then(() => o.keyNamed(key)).catch(() => "stale"), bound]);
    } finally { clearTimeout(t); }
    if (named === "stale" || named === null || named === undefined) return end1(failed("error"));
    if (typeof named !== "object") return end1(failed("no_key"));
    if (!timeLeft()) return end1(failed("error"));
  }

  // (the engine's files: a 0700 directory of ours on the tmpfs, removed in every case below; the handoff directory must
  //  be this user's own, a real directory (not a link) and on a tmpfs, or nothing secret is written)
  let dir = null, result;
  try {
    let staged;
    try { staged = stageEngine({ shm, uid, isTmpfs, fsx, cred, key, cache: o.cache, tag: "save", home }); } catch (e) {
      if (e?.code !== "not_private" && e?.code !== "in_home") throw e;
      warn(e.code === "in_home" ? "staging_in_home" : "staging_not_private_tmpfs");
      return end1(failed("error"));
    }
    dir = staged.dir;
    const ctx = staged.ctx;

    let done = 0;
    const tick = o.every(() => o.say({ saving: { done_bytes: done, total_bytes: null } }), SAVE_PROGRESS_MS);
    try {
      const left = () => Math.max(1, end - now());
      const backup = () => o.run({
        op: "backup", sources: [home], host: "sagebrush-host", ...(excludes.length ? { excludes } : {}),
        ...(isId(o.host) ? { tags: [`sagebrush.host=${o.host}`] } : {}),
        uploads: stop?.uploads ?? DEFAULT_UPLOADS, ...(stop?.inflight_mib ? { inflight_mib: stop.inflight_mib } : {}), deadline_ms: left(),
      }, { ctx, ms: left() + REPORT_MARGIN_MS / 2, onProgress: (n) => { done = n; } });
      // (a key accepted without the open proof (K3): a repository that won't open with it, or isn't there, is that key's
      //  failure, said as repo_key_unproven (the pod is held), and never a first save that would init with it)
      const unproven = keyUnproven(o.s, key, fsx);
      const work = async () => {
        let r = await backup();
        if (!r.ok && unproven && ["open_failed", "repository_missing", "config_invalid"].includes(r.code)) return failed("repo_key_unproven");
        // (a repository's first save: it is made, then saved to; a fresh home after restored:null comes here. Each further
        //  call only while time is left: past the cutoff the save ends, with no more engine calls)
        if (!r.ok && r.code === "repository_missing") {
          if (!timeLeft()) return failed("error");
          const i = await o.run({ op: "init" }, { ctx, ms: left() });
          if (!i.ok && i.code !== "repository_exists") return failed(failWord(i.code));
          if (!timeLeft()) return failed("error");
          r = await backup();
        }
        if (!r.ok) return failed(failWord(r.code));
        if (unproven) clearKeyUnproven(o.s, key, fsx);
        const v = r.value;
        return { line: { saved: { snapshot: v.snapshot.id, bytes: v.snapshot.summary?.total_bytes_processed ?? null, uploaded_bytes: v.uploaded_bytes, uploads_peak: v.uploads_peak }, ...tag }, code: 0 };
      };
      result = await work();
    } finally { o.clearEvery(tick); }
  } catch (e) {
    if (e?.staged && fsx.existsSync(e.staged)) warn("staging_left");
    result = failed("error");
  } finally {
    // (the engine's directory removed, and proven gone, BEFORE the end line: a credential left on the tmpfs is said)
    unstageEngine(dir, { shm, tag: "save", fsx, warn });
    if (result) end1(result);
  }
  return { code: result?.code ?? 4 };
}

/** How long the stop's sweep keeps killing and re-reading before it says the uid isn't proven empty. */
export const SWEEP_MS = 5000;

/**
 * This machine's processes from /proc: { pid, ppid, uids (real, effective, saved, filesystem), zombie } for each one
 * whose status reads (a process that ends meanwhile is skipped). A process table that can't be read throws: nothing
 * can be proven from it.
 */
export function procList({ fsx = fs, root = "/proc" } = {}) {
  const out = [];
  const names = fsx.readdirSync(root);
  for (const n of names) {
    if (!/^[0-9]+$/.test(n)) continue;
    let t;
    // (a process that ended meanwhile is gone; one whose status can't be read is unknown, never assumed someone
    //  else's: the sweep can't prove the uid empty while it is there)
    try { t = fsx.readFileSync(join(root, n, "status"), "utf8"); } catch (e) {
      if (e?.code !== "ENOENT" && e?.code !== "ESRCH") out.push({ pid: Number(n), ppid: null, uids: null, unknown: true, zombie: false });
      continue;
    }
    const field = (k) => (t.match(new RegExp(`^${k}:\\s*(\\S+)`, "m")) ?? [])[1];
    const uids = ((t.match(/^Uid:\s*(.*)$/m) ?? [])[1] ?? "").trim().split(/\s+/).map(Number);
    const ppid = Number(field("PPid"));
    if (uids.length !== 4 || !uids.every(Number.isSafeInteger) || !Number.isSafeInteger(ppid)) continue;
    out.push({ pid: Number(n), ppid, uids, zombie: field("State") === "Z" });
  }
  return out;
}

/**
 * The stop's sweep (pod plan N2): every other process of `uid` (an ssh session, a student's own nohup job) killed, and
 * proven gone, before the save reads the home. The host itself and its ancestors are spared (what started it is not
 * the member's work), and a zombie is already gone. A process is the member's when any of its uids (real, effective,
 * saved, filesystem) is `uid`. A table that can't be read, or that doesn't list this process, proves nothing (unproven).
 * ONLY on a pod, where host.json's stop_sweep is on: a user-mode
 * host anywhere else must never kill its user's processes. Returns { proven, killed }.
 */
export async function sweepUid({ uid = process.getuid(), self = process.pid, list = procList, kill = (pid) => process.kill(pid, "SIGKILL"),
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)), now = Date.now, ms = SWEEP_MS, spare = [] } = {}) {
  const t0 = now();
  let killed = 0;
  for (;;) {
    let procs;
    try { procs = list(); } catch { return { proven: false, killed }; }
    const byPid = new Map(procs.map((p) => [p.pid, p]));
    if (!byPid.has(self)) return { proven: false, killed };
    // (the host and every ancestor are spared; the ancestry must be traceable up to the root of the process tree, since
    //  a parent that can't be read hides which processes above it are ancestors: then nothing is killed, unproven)
    const spared = new Set([self, 1]); // (and pid 1, the container's own init, whoever runs it)
    let p = self, traced = false;
    for (let n = 0; n < 4096; n++) {
      const e = byPid.get(p);
      if (!e || e.unknown || !Number.isSafeInteger(e.ppid)) break;
      spared.add(p);
      if (e.ppid <= 1) { traced = true; break; }
      p = e.ppid;
    }
    if (!traced) return { proven: false, killed };
    // (`spare`: the host's own helpers, its lock's flock above all, and their children: never killed, or the lock (and
    //  with it the one-save-at-a-time rule) would go with them)
    const kept = new Set(spare.filter((x) => Number.isSafeInteger(x) && x > 1));
    for (let grew = kept.size > 0; grew;) {
      grew = false;
      for (const e of procs) if (!kept.has(e.pid) && kept.has(e.ppid)) { kept.add(e.pid); grew = true; }
    }
    for (const x of kept) spared.add(x);
    const left = procs.filter((p) => (p.unknown || (p.uids ?? [p.uid]).includes(uid)) && !p.zombie && !spared.has(p.pid));
    if (!left.length) return { proven: true, killed };
    if (now() - t0 >= ms) return { proven: false, killed };
    for (const p of left) { try { kill(p.pid); killed++; } catch { /* (gone meanwhile) */ } }
    await sleep(50);
  }
}
