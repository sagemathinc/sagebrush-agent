// Host backup (design: agent-autonomous-host-backup.md r3.3 §1, §6): the client of the `sagebrush-agent-backup` binary.
//
// The binary takes ONE JSON request on stdin and writes ONE JSON object on stdout: `{ ok: true, ... }` or
// `{ ok: false, error: { code, message } }`, with exit status 0 exactly when ok. Secrets never pass through here: the
// binary reads the destination and the host key itself, by path, from the state and secrets directories named in argv.
//
// This module:
// - builds only the closed requests the binary accepts (the same shapes as its own parser), refusing anything else
//   before any process starts;
// - runs it with an empty environment, as the leader of its own process group, and kills the whole group when the
//   call settles (exit, deadline or abort), so nothing it started outlives the call;
// - bounds what it reads: stdout past OUT_MAX, or anything but exactly one JSON object agreeing with the exit status,
//   is `bad_result`; stderr keeps its first ERR_MAX bytes for the audit and the rest is read and dropped;
// - returns `{ ok: true, value }` or `{ ok: false, code, message }`, where a binary's own code is kept only if it is
//   one the binary can give (CODES); a local failure (spawn, deadline, abort, a bad result) has its own code.

import { spawn } from "node:child_process";
import * as fs from "node:fs";
import { refuse } from "../bytes.mjs";
import { BACKUP_CACHE_DIR, BACKUP_STATE_DIR, HOST_SECRETS_DIR } from "./names.mjs";
import { checkPinned, pinnedOnce } from "./release-pin.mjs";

/** The binary's error codes (backup/src). Anything else from it is reported as bad_result. */
export const CODES = Object.freeze([
  "add_key_failed", "backup_failed", "capability_refused", "check_failed", "config_invalid", "config_missing",
  "destination_refused", "destination_unavailable", "dump_failed", "forget_failed", "index_failed", "init_failed",
  "list_failed", "no_space", "open_failed", "prune_failed", "quota_exceeded", "readback_failed", "repository_exists",
  "repository_missing", "request_invalid", "restore_absent", "restore_failed", "snapshot_missing", "tree_absent", "tree_failed", "tree_refused",
  "usage", "usage_failed",
]);
/** Local failures of a call, never from the binary. */
export const LOCAL_CODES = Object.freeze(["spawn_failed", "timed_out", "aborted", "bad_result"]);
/**
 * The host console's second closed code set. A host console command's one JSON line (`host backup init`, `host backup
 * attach`, `host restore list` and the other restore commands) refuses with a code from schema/fleet/reasons.json, or
 * with one of these: the binary's own codes and its local failures, kept as they are because they tell the person
 * what went wrong (destination_unavailable vs open_failed). `aborted` is not one: a call the console's signal stopped
 * is reported as outcome_unknown.
 */
export const CONSOLE_CODES = Object.freeze([...CODES, ...LOCAL_CODES.filter((c) => c !== "aborted")]);
export const OUT_MAX = 32 * 1024 * 1024;
export const ERR_MAX = 64 * 1024;
/** After a kill, how long the call waits for the process to be reaped before it settles anyway. */
const GRACE_MS = 2000;

/** The binary's own request cap (backup/src/main.rs MAX_REQUEST): checked on the serialized request before spawning. */
export const MAX_REQUEST = 64 * 1024;
const SNAPSHOT_ID = /^[0-9a-f]{64}$/;
/** A `tree` page's cursor (backup/src/ops.rs tree): the snapshot, sha256 of the path, the next entry's index. */
const TREE_CURSOR = /^[0-9a-f]{64}:[0-9a-f]{64}:(0|[1-9][0-9]{0,15})$/;
// The binary's own rules (backup/src/ops.rs): a tag is 1-128 of [A-Za-z0-9._:=-] with an "=", never the binary's own
// `sagebrush.walk=` mark; a host is 1-64 of [A-Za-z0-9-]. Every other field here is at least as strict as the binary.
const TAG = /^(?=[^=]*=)(?!sagebrush\.walk=)[A-Za-z0-9._:=-]{1,128}$/;
/** The tag the binary adds to every snapshot it makes, all of them strict (config tree d2r8): never a caller's. */
export const STRICT_MARK = "sagebrush.walk=strict";
const HOST = /^[A-Za-z0-9-]{1,64}$/;
const U32 = (n) => Number.isSafeInteger(n) && n >= 0 && n <= 0xffffffff;
const absPath = (p) => typeof p === "string" && p.startsWith("/") && !p.includes("\0") && !p.split("/").includes("..");
const relPath = (p) => typeof p === "string" && p.length > 0 && !p.startsWith("/") && !p.includes("\0") && !p.split("/").some((s) => s === ".." || s === "");
const nonEmpty = (s) => typeof s === "string" && s.length > 0 && s.length <= 256 && !/[\0\n,]/.test(s);
/** One `excludes` entry as a backup request takes it (user-save.mjs names only these). */
export const excludeOk = nonEmpty;
const keysOf = (o) => Object.keys(o).sort().join(",");

/**
 * The closed requests, by op: required fields, optional fields, and a check of the whole request. These match the
 * binary's own parser (deny_unknown_fields), so a request this refuses is one the binary would refuse too.
 */
const OPS = Object.freeze({
  init: { req: [], opt: [], ok: () => true },
  "add-key": { req: ["password_file"], opt: [], ok: (r) => absPath(r.password_file) },
  backup: {
    req: ["sources", "host"], opt: ["tags", "parent", "excludes", "uploads", "inflight_mib", "deadline_ms"],
    ok: (r) => Array.isArray(r.sources) && r.sources.length > 0 && r.sources.length <= 1024 && r.sources.every(absPath)
      && typeof r.host === "string" && HOST.test(r.host)
      && (r.tags === undefined || (Array.isArray(r.tags) && r.tags.length <= 63 && r.tags.every((t) => typeof t === "string" && TAG.test(t))))
      && (r.parent === undefined || r.parent === null || SNAPSHOT_ID.test(r.parent))
      && (r.excludes === undefined || (Array.isArray(r.excludes) && r.excludes.length <= 1024 && r.excludes.every(nonEmpty)))
      // (pack uploads in flight at once, and the save's time from now: backup/src/ops.rs upload_plan's bounds)
      && (r.uploads === undefined || (Number.isSafeInteger(r.uploads) && r.uploads >= 1 && r.uploads <= 32))
      && (r.inflight_mib === undefined || (Number.isSafeInteger(r.inflight_mib) && r.inflight_mib >= 64 && r.inflight_mib <= 1024))
      && (r.deadline_ms === undefined || (Number.isSafeInteger(r.deadline_ms) && r.deadline_ms >= 1 && r.deadline_ms <= 7 * 24 * 3600 * 1000)),
  },
  readback: { req: ["snapshot"], opt: [], ok: (r) => SNAPSHOT_ID.test(r.snapshot) },
  "check-data": { req: ["part", "of"], opt: [], ok: (r) => U32(r.of) && r.of >= 1 && r.of <= 1000 && U32(r.part) && r.part >= 1 && r.part <= r.of },
  snapshots: { req: [], opt: [], ok: () => true },
  repo: { req: [], opt: [], ok: () => true },
  dump: { req: ["snapshot", "path"], opt: [], ok: (r) => SNAPSHOT_ID.test(r.snapshot) && relPath(r.path) },
  forget: { req: ["snapshots"], opt: [], ok: (r) => Array.isArray(r.snapshots) && r.snapshots.length > 0 && r.snapshots.length <= 10000 && r.snapshots.every((s) => SNAPSHOT_ID.test(s)) && new Set(r.snapshots).size === r.snapshots.length },
  prune: { req: [], opt: [], ok: () => true },
  usage: { req: ["snapshot"], opt: ["path"], ok: (r) => SNAPSHOT_ID.test(r.snapshot) && (r.path === undefined || relPath(r.path)) },
  tree: { req: ["snapshot", "path"], opt: ["cursor"], ok: (r) => SNAPSHOT_ID.test(r.snapshot) && relPath(r.path) && (r.cursor === undefined || r.cursor === null || TREE_CURSOR.test(r.cursor)) },
});
// `restore` is not here: a restore runs only through the launcher's restore runner (it must drop CAP_SYS_RESOURCE
// first), never from the supervisor. The one other caller is a user-mode host's start (user-restore.mjs), which holds
// no capabilities to drop: it passes `allowRestore` (userBackupBinary only), and the request is checked as RESTORE.
/** A restore request, as the binary's parser takes it: `digests.json` beside an absolute `dest` (backup/src/ops.rs). */
const RESTORE = Object.freeze({
  req: ["snapshot", "dest", "digests"], opt: ["path"],
  // (as the binary's serde: the snapshot a string (no array that stringifies to one), and a path absent, null or relative)
  ok: (r) => typeof r.snapshot === "string" && SNAPSHOT_ID.test(r.snapshot) && absPath(r.dest) && absPath(r.digests)
    && r.digests === `${r.dest.replace(/\/[^/]*$/, "")}/digests.json` && r.dest !== r.digests && (r.path === undefined || r.path === null || relPath(r.path)),
});

/** Check a request against its op's closed shape. Returns the request, or refuses (bad_form). */
export function checkRequest(r, { allowRestore = false } = {}) {
  const ops = allowRestore ? { ...OPS, restore: RESTORE } : OPS;
  if (r === null || typeof r !== "object" || Array.isArray(r) || typeof r.op !== "string" || !Object.hasOwn(ops, r.op)) {
    refuse("bad_form", "backup request: unknown op");
  }
  const spec = ops[r.op];
  const keys = Object.keys(r).filter((k) => k !== "op");
  if (!spec.req.every((k) => Object.hasOwn(r, k)) || !keys.every((k) => spec.req.includes(k) || spec.opt.includes(k)) || !spec.ok(r)) {
    refuse("bad_form", `backup request: not a valid ${r.op} request`);
  }
  if (Buffer.byteLength(JSON.stringify(r)) > MAX_REQUEST) refuse("bad_form", "backup request: larger than the binary takes (64 KiB)");
  return r;
}

const HEX64 = (v) => typeof v === "string" && SNAPSHOT_ID.test(v);
const str = (v, max) => typeof v === "string" && v.length <= max;
const strs = (v, n, max) => Array.isArray(v) && v.length <= n && v.every((x) => str(x, max));
const SUMMARY = ["files_new", "files_changed", "files_unmodified", "total_files_processed", "total_bytes_processed", "data_added_packed"];
/** A snapshot as the binary reports it (backup/src/ops.rs snapshot_json), exactly. */
export const isSnapshot = (v) => exactKeys(v, ["id", "time", "tree", "host", "paths", "tags", "summary"])
  && HEX64(v.id) && str(v.time, 128) && HEX64(v.tree) && str(v.host, 255) && strs(v.paths, 1024, 4096) && strs(v.tags, 64, 128)
  && (v.summary === null || (exactKeys(v.summary, SUMMARY) && SUMMARY.every((k) => Number.isSafeInteger(v.summary[k]) && v.summary[k] >= 0)));
/** Each op's exact success value (without `ok`), as the binary writes it. */
const SUCCESS = Object.freeze({
  init: (v) => exactKeys(v, ["initialized"]) && v.initialized === true,
  "add-key": (v) => exactKeys(v, ["key"]) && str(v.key, 128) && v.key.length > 0,
  // (uploaded_bytes: the bytes of the packs this save stored; uploads_peak: the most pack uploads it had in flight at once)
  backup: (v) => exactKeys(v, ["snapshot", "cache_full", "uploaded_bytes", "uploads_peak"]) && isSnapshot(v.snapshot) && typeof v.cache_full === "boolean"
    && Number.isSafeInteger(v.uploaded_bytes) && v.uploaded_bytes >= 0 && Number.isSafeInteger(v.uploads_peak) && v.uploads_peak >= 0 && v.uploads_peak <= 32,
  // (the repository's id from its config, and its snapshot count: user-restore.mjs checks the id against the binding)
  repo: (v) => exactKeys(v, ["repo_id", "snapshots"]) && HEX64(v.repo_id) && Number.isSafeInteger(v.snapshots) && v.snapshots >= 0,
  // (a restore's: the snapshot restored, the special files skipped, and the digest list's hash)
  restore: (v) => exactKeys(v, ["snapshot", "skipped_special", "digests_sha256"]) && HEX64(v.snapshot) && Number.isSafeInteger(v.skipped_special)
    && v.skipped_special >= 0 && HEX64(v.digests_sha256),
  readback: (v) => exactKeys(v, ["snapshot", "findings"]) && isSnapshot(v.snapshot) && Number.isSafeInteger(v.findings) && v.findings >= 0,
  "check-data": (v) => exactKeys(v, ["part", "of", "findings"]) && U32(v.part) && U32(v.of) && Number.isSafeInteger(v.findings) && v.findings >= 0,
  snapshots: (v) => exactKeys(v, ["snapshots"]) && Array.isArray(v.snapshots) && v.snapshots.length <= 100_000 && v.snapshots.every(isSnapshot),
  dump: (v) => exactKeys(v, ["text"]) && typeof v.text === "string",
  forget: (v) => exactKeys(v, ["forgotten"]) && Number.isSafeInteger(v.forgotten) && v.forgotten >= 0,
  prune: (v) => exactKeys(v, ["stats"]) && str(v.stats, 8192),
  // The space a restore of the path can need, after the fill and at its peak: exact inodes, upper bounds on blocks.
  usage: (v) => exactKeys(v, ["snapshot", "entries", "inodes", "blocks_upper", "peak_inodes", "peak_blocks_upper", "block_size"]) && HEX64(v.snapshot)
    && ["entries", "inodes", "blocks_upper", "peak_inodes", "peak_blocks_upper"].every((k) => Number.isSafeInteger(v[k]) && v[k] >= 0)
    && v.inodes <= v.entries && v.peak_inodes >= v.inodes && v.peak_blocks_upper >= v.blocks_upper && v.block_size === 4096,
  // One page of a saved subtree's listing (never empty; its continuity is the caller's to check).
  tree: (v) => exactKeys(v, ["entries", "next"]) && Array.isArray(v.entries) && v.entries.length >= 1 && v.entries.length <= 2048
    && v.entries.every(isTreeEntry) && (v.next === null || (typeof v.next === "string" && TREE_CURSOR.test(v.next))),
});
/** One `tree` entry, exactly: stored metadata (null where the snapshot has none) and a regular file's content digest. */
const TREE_TYPES = ["dir", "file", "symlink", "other"];
const isTreeEntry = (e) => exactKeys(e, ["index", "path", "type", "mode", "uid", "gid", "nlink", "size", "sha256"])
  && Number.isSafeInteger(e.index) && e.index >= 0 && str(e.path, 65536) && !e.path.startsWith("/") && TREE_TYPES.includes(e.type)
  && (e.mode === null || (U32(e.mode) && e.mode <= 0o7777)) && (e.uid === null || U32(e.uid)) && (e.gid === null || U32(e.gid))
  && (e.nlink === null || (Number.isSafeInteger(e.nlink) && e.nlink >= 1)) && Number.isSafeInteger(e.size) && e.size >= 0
  && (e.type === "file" ? HEX64(e.sha256) : e.sha256 === null);
const exactKeys = (o, keys) => o !== null && typeof o === "object" && !Array.isArray(o)
  && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));

/**
 * Run one request. `ctx`: { bin (the release's binary, absolute), state, secrets, cache (absolute directories) }.
 * Options: { ms (the deadline, required), signal, outMax = OUT_MAX, onProgress(done_bytes) (a backup's progress: the
 * bytes of the packs stored so far, called only when it grows), spawnFn (tests) }.
 * Resolves to { ok: true, value, stderr } or { ok: false, code, message, stderr }; never rejects for anything the
 * binary or the process does. It refuses (before any process starts) only a bad request or a bad ctx.
 */
export const BACKUP_BIN = "bin/sagebrush-agent-backup";
export const BACKUP_PIN = "lib/fleet/host/backup.sha256";

/**
 * The backup binary as every caller runs it (backup runs, restore list and begin, backup attach, init): the release's
 * binary under `release` (an absolute path), and the launcher's context paths (names.mjs, pinned to launcher
 * restore.rs). The ONE production caller of runBackupOp. Before its first spawn the binary's bytes are checked against
 * the release's pin (release-pin.mjs's checkPinned, once per runner; a refusal, not_granted, holds for every later
 * call), so a hand-copied or replaced binary never runs as root.
 */
export function realBackupBinary(release, { rootUid = 0, fsx = fs, spawnFor = null } = {}) {
  if (typeof release !== "string" || !release.startsWith("/")) refuse("bad_form", "backup binary: the release is required");
  // `spawnFor(run)`: a backup run's spawn (its worker scope, backup-run.mjs scopedSpawn) for a call made with `run`.
  return pinnedOnce(
    () => checkPinned(release, { rel: BACKUP_BIN, pinRel: BACKUP_PIN, name: "sagebrush-agent-backup", what: "the backup binary" }, { rootUid, fsx }),
    (req, { ms, run, onProgress } = {}) => runBackupOp(req, { bin: `${release}/${BACKUP_BIN}`, state: BACKUP_STATE_DIR, secrets: HOST_SECRETS_DIR, cache: BACKUP_CACHE_DIR },
      { ms, onProgress, ...(run && spawnFor ? { spawnFn: spawnFor(run) } : {}) }),
  );
}

/**
 * The backup binary for a user-mode host's stop and start (user-save.mjs): the release's own binary, checked against
 * the release's pin once before the first spawn, as realBackupBinary does; the release is owned by root or by the
 * user running it (user mode runs from either). Each call names its own directories (`ctx`: { state, secrets, cache },
 * the save's tmpfs copies), since nothing is fixed at root's paths here. `bin`: a test seam (a stand-in, no pin).
 * Resolves as runBackupOp, and a pin refusal or a bad ctx as { ok: false, code: "not_granted" | "spawn_failed" }.
 */
export function userBackupBinary(release, { uid = process.getuid(), bin = null, fsx = fs } = {}) {
  const call = (path) => (req, { ctx, ms, onProgress, signal } = {}) => runBackupOp(req, { bin: path, ...ctx }, { ms, onProgress, allowRestore: true, ...(signal ? { signal } : {}) });
  if (bin) return call(bin);
  let owner = uid;
  try { if (fsx.statSync(release).uid === 0) owner = 0; } catch { /* (the pin check refuses it) */ }
  const run = pinnedOnce(() => checkPinned(release, { rel: BACKUP_BIN, pinRel: BACKUP_PIN, name: "sagebrush-agent-backup", what: "the backup binary" }, { rootUid: owner, fsx }),
    (req, o) => call(`${release}/${BACKUP_BIN}`)(req, o));
  return async (req, o) => {
    try { return await run(req, o); } catch (e) { return { ok: false, code: e?.code === "not_granted" ? "not_granted" : "spawn_failed", message: "", stderr: "" }; }
  };
}

/**
 * The console command's own abort (init/run d3 §5.2): set once by a root console command (host-main), it applies to
 * every binary call the command makes that has no signal of its own, and to every other child it runs (effects.mjs
 * runArgv: the launcher, setquota, systemctl). A first SIGINT, SIGTERM or SIGHUP aborts it:
 * the call in flight is killed with its process group, and every later call answers `aborted` without starting.
 */
let current = null;
export function setCommandSignal(signal) { current = signal ?? null; }
/** The console command's signal, or null outside one. */
export const commandSignal = () => current;

/**
 * Installs the console command's signal handlers BEFORE its first spawn: the first SIGINT, SIGTERM or SIGHUP aborts
 * `controller` (and so the binary call in flight); a later one is ignored, so the command never exits mid-abort. The
 * command then ends by itself, nonzero (its calls answer `aborted`). Returns a remover. `proc`: the process (tests).
 */
export function installCommandSignals(controller, proc = process) {
  const on = () => { if (!controller.signal.aborted) controller.abort(); };
  for (const s of ["SIGINT", "SIGTERM", "SIGHUP"]) proc.on(s, on);
  setCommandSignal(controller.signal);
  return () => { for (const s of ["SIGINT", "SIGTERM", "SIGHUP"]) proc.off(s, on); setCommandSignal(null); };
}

/**
 * A console command's input: stdin's bytes up to its end, at most `max` (past it, what was read: the caller refuses
 * the size). The command's signal ends the wait (a held-open pipe or a terminal no longer keeps the command alive):
 * it rejects `bad_form`, having read no input. `stdin`, `signal`: seams.
 */
export function readCommandInput({ stdin = process.stdin, signal = commandSignal(), max = 64 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    const done = (f) => {
      stdin.off("data", onData); stdin.off("end", onEnd); stdin.off("error", onError); signal?.removeEventListener("abort", onAbort);
      stdin.pause?.();
      f();
    };
    const onData = (c) => { chunks.push(c); n += c.length; if (n > max) done(() => resolve(Buffer.concat(chunks))); };
    const onEnd = () => done(() => resolve(Buffer.concat(chunks)));
    const onError = (e) => done(() => reject(e));
    const onAbort = () => done(() => { try { refuse("bad_form", "the input wasn't read: the command was stopped"); } catch (e) { reject(e); } });
    if (signal?.aborted) { onAbort(); return; }
    stdin.on("data", onData);
    stdin.once("end", onEnd);
    stdin.once("error", onError);
    signal?.addEventListener("abort", onAbort, { once: true });
    stdin.resume?.();
  });
}

/** The binary's progress line on stderr, whole (backup/src/ops.rs Progress). */
const PROGRESS_LINE = /^\{"v":1,"progress":\{"done_bytes":(0|[1-9][0-9]{0,19})\}\}$/;
/** A partial stderr line is kept up to this many bytes; a longer one is passed on as text, never read as progress. */
const LINE_MAX = 4096;
const U64_MAX = 18446744073709551615n;

/**
 * stderr's text for the audit, with the progress lines taken out: `take(chunk)` returns the bytes to keep (everything
 * but whole progress lines) and calls `progress(n)` for each one whose n is larger than any before.
 */
export function stderrSplitter(progress) {
  // (midLine: the start of the current line was already passed on as text, an over-long partial line, so its rest is
  //  text too, never read as progress)
  let partial = Buffer.alloc(0), last = -1, midLine = false;
  const take = (chunk) => {
    const keep = [];
    let buf = partial.length ? Buffer.concat([partial, chunk]) : chunk;
    for (let i = buf.indexOf(10); i >= 0; i = buf.indexOf(10)) {
      const line = buf.subarray(0, i);
      // (the engine's progress line (u64, up to 20 digits) is never audit text; a value beyond a safe integer is
      //  dropped rather than reported)
      // (and only a value the engine can write, a u64: a larger number is text like any other line)
      let m = !midLine && line.length < 64 ? PROGRESS_LINE.exec(line.toString("latin1")) : null;
      if (m && BigInt(m[1]) > U64_MAX) m = null;
      midLine = false;
      if (m) {
        const n = Number(m[1]);
        if (Number.isSafeInteger(n) && n > last) { last = n; try { progress?.(n); } catch { /* (the caller's own fault) */ } }
      } else keep.push(buf.subarray(0, i + 1));
      buf = buf.subarray(i + 1);
    }
    if (buf.length > LINE_MAX) { keep.push(buf); buf = Buffer.alloc(0); midLine = true; }
    partial = Buffer.from(buf);
    return Buffer.concat(keep);
  };
  // (what's left of a last line without its newline: text, kept for the audit)
  take.rest = () => partial;
  return take;
}

/**
 * The audit's stderr: the text `stderrSplitter` passes on, its first ERR_MAX bytes kept and the rest dropped. A chunk
 * that was all progress keeps nothing (a long save's thousands of progress chunks hold no entry each until it ends).
 */
export function stderrAudit(progress, max = ERR_MAX) {
  const split = stderrSplitter(progress);
  const parts = [];
  let len = 0;
  return {
    add(chunk) {
      const b = split(chunk);
      if (b.length && len < max) parts.push(b.subarray(0, max - len));
      len += b.length;
    },
    text: () => Buffer.concat([...parts, split.rest()]).subarray(0, max).toString("utf8"),
    parts: () => parts.length,
  };
}

export function runBackupOp(req, ctx, { ms, signal = commandSignal(), outMax = OUT_MAX, onProgress, spawnFn = spawn, allowRestore = false } = {}) {
  checkRequest(req, { allowRestore });
  for (const k of ["bin", "state", "secrets", "cache"]) if (!absPath(ctx?.[k])) refuse("bad_form", `backup binary: ${k} must be an absolute path`);
  if (!(ms > 0)) refuse("bad_form", "backup binary: a deadline is required");
  // (--parent-pid: the binary binds itself to this process before any work, and dies with it; init/run d3 §5.3)
  const argv = ["--state", ctx.state, "--secrets", ctx.secrets, "--cache", ctx.cache, "--parent-pid", String(process.pid)];
  return new Promise((resolve) => {
    const local = (code, message, stderr = "") => ({ ok: false, code, message, stderr });
    if (signal?.aborted) { resolve(local("aborted", "aborted before it started")); return; }
    let child;
    try { child = spawnFn(ctx.bin, argv, { env: {}, stdio: ["pipe", "pipe", "pipe"], detached: true }); } catch (e) {
      resolve(local("spawn_failed", String(e?.code ?? e))); return;
    }
    const out = [];
    let outLen = 0, overflow = false, why = null, settled = false, exited = null, hard = null;
    const group = () => { try { process.kill(-child.pid, "SIGKILL"); } catch { /* gone */ } };
    // (the progress lines go to onProgress, not into the audit's stderr: a long save's lines never crowd out its errors)
    const audit = stderrAudit(onProgress);
    const stderrText = audit.text;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer); clearTimeout(hard);
      signal?.removeEventListener("abort", onAbort);
      group();
      child.stdout.destroy(); child.stderr.destroy();
      resolve(result);
    };
    const kill = (w) => {
      if (settled || why !== null) return;
      why = w;
      group();
      if (exited !== null) finish(local(w, w, stderrText()));
      else hard = setTimeout(() => finish(local(w, w, stderrText())), GRACE_MS);
    };
    const onAbort = () => kill("aborted");
    const timer = setTimeout(() => kill("timed_out"), ms);
    signal?.addEventListener("abort", onAbort, { once: true });
    child.on("error", (e) => { if (exited === null && why === null) finish(local("spawn_failed", String(e?.code ?? e))); });
    child.stdout.on("data", (b) => {
      if (outLen + b.length > outMax) { overflow = true; kill("bad_result"); return; }
      out.push(b); outLen += b.length;
    });
    child.stderr.on("data", (chunk) => audit.add(chunk));
    child.stdin.on("error", () => { /* the binary may exit before reading all of it; its result says why */ });
    child.on("close", (code, sig) => {
      exited = { code, sig };
      if (why !== null) { finish(local(why, overflow ? "stdout over its limit" : why, stderrText())); return; }
      finish(parseResult(Buffer.concat(out).toString("utf8"), code, sig, stderrText(), req.op));
    });
    child.stdin.end(JSON.stringify(req));
  });
}

/**
 * Read the binary's stdout for a request of op `op`: exactly one JSON object, agreeing with the exit status, either
 * that op's exact success shape or a closed error with a code the binary can give.
 */
export function parseResult(text, code, sig, stderr = "", op) {
  const bad = (message) => ({ ok: false, code: "bad_result", message, stderr });
  if (sig) return bad(`killed by ${sig}`);
  const lines = text.split("\n");
  if (lines.length > 2 || (lines.length === 2 && lines[1] !== "")) return bad("not exactly one line");
  let v;
  try { v = JSON.parse(lines[0]); } catch { return bad("not JSON"); }
  if (v === null || typeof v !== "object" || Array.isArray(v) || typeof v.ok !== "boolean") return bad("not a result object");
  if (v.ok !== (code === 0)) return bad("ok disagrees with the exit status");
  if (v.ok) {
    const { ok, ...value } = v;
    if (!Object.hasOwn(SUCCESS, op) || !SUCCESS[op](value)) return bad(`not a closed ${op} result`);
    return { ok: true, value, stderr };
  }
  const e = v.error;
  if (e === null || typeof e !== "object" || keysOf(e) !== "code,message" || typeof e.message !== "string" || !CODES.includes(e.code) || keysOf(v) !== "error,ok") {
    return bad("not a closed error");
  }
  return { ok: false, code: e.code, message: e.message.slice(0, 4096), stderr };
}
