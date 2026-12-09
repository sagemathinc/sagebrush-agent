// The user-mode host (user-mode host d1; rulings Dec 1 2026: "the host package runs inside a Docker container or a VM,
// unprivileged, without systemd and without root", and it is the default path). It runs as the invoking user, its
// state under $XDG_STATE_HOME/sagebrush (~/.local/state/sagebrush by default), and its agents' turns are child
// processes of the host (user-turns.mjs). The root, systemd and broker mode (host-main.mjs realDeps) is frozen with the
// rest of the per-agent isolation work: untouched and unused here.
//
// The same daemon (host-main.mjs hostRun), identity, pairing, chain sync, grant executor, grant intake and audit stream
// run unchanged; only their seams differ:
// - the owner is the invoking user: the lock, the identity and the keys are that user's 0600 files under the state
//   directory (rootUid and brokerUid are its uid; uid 0 is refused, as the broker account's uid 0 always was);
// - the machine id is /etc/machine-id when there is one, else <state>/machine-id, made once (a container usually has
//   none; clone detection then only sees a copied state directory moved to another state directory's machine);
// - the executor's effects (userEffects) start an agent by activating its turn runner, stop it by killing its turns'
//   process groups and proving them empty; units, masks and the systemd version are records, not systemd;
// - containment kills every recorded turn group and proves it empty, and raises no fence (there is no person op yet
//   that could lower one);
// - no broker, no published map; the grant's acknowledgement is recorded under <state>/acks (the service has no ack
//   route yet); the execution lease, the restore and the backup are off (they need the launcher).
// Nothing a grant says about workspaces, broker rights, files or root is enforced in user mode: the agent runs with the
// user's own rights, by design (the host is the person's boundary; nest it in a container for a smaller one).

import fs from "node:fs";
import { randomBytes } from "node:crypto";
import { availableParallelism, homedir, totalmem } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { FleetError, isId, refuse } from "../index.mjs";
import { QUALIFIED_MAJOR } from "./host-preflight.mjs";
import { classify, firstBoot } from "./identity.mjs";
import { fenced } from "./fence.mjs";
import { STEPS } from "./deprovision-record.mjs";
import { AGENT_SLICE, agentSlice, agentUnit } from "./names.mjs";
import { writeDurable } from "./store.mjs";
import { Procs, TurnHost, TurnMarks, ledgerMarks, sendLocal } from "./user-turns.mjs";
import { CA_HINT, hasCaBundle, runtimeOf } from "./user-clis.mjs";
import { DEV_AUD, dialPeer, parseDevPageOrigins, parseListen, peerSessions } from "./listener.mjs";
import { bindingReader, keyNamedBy, keyStore, ownPlacement, repoKeyProvider } from "./repo-key.mjs";
import { REPO_ID_PART } from "../core/chain.mjs";
import { peerMessages } from "./peer-messages.mjs";
import { appendLine } from "./user-turns.mjs";
import { allWithin } from "./kernel-sessions.mjs";
import { groupEnded } from "./kernel-provider.mjs";
import { userBackupBinary } from "./backup-binary.mjs";
import { SAVE_FILE, SHM_DIR, STOP_FILE, handoffOk, repoKey, stopSave, sweepUid, takeFile } from "./user-save.mjs";
import { startRestore } from "./user-restore.mjs";
import { repoChecker } from "./repo-check.mjs";
import { resolveCli } from "./cli-bins.mjs";
import { toolCacheRoot } from "../../tool-fetch.mjs";
import { browserCandidatesOf, candidatesPublisher } from "./candidates-publish.mjs";

/** The sessions the listener's WebSocket keepalive runs on (a ping every 25 s): a peer's, ended after 90 s without a
 * pong or a frame; a browser page's, pings only, never ended by it (a page answers nothing to the host's encrypted
 * keepalive, so behind a proxy that drops pongs an idle page would be cut; see #296). */
export const KEEPALIVE_KINDS = Object.freeze(["peer", "browser"]);
/** Start the listener's keepalive on one session, by its kind. */
export function keepAliveFor(sess) {
  if (sess.kind === "peer") sess.keepalive();
  else if (sess.kind === "browser") sess.keepalive(undefined, 0);
}

/** The state directory: $XDG_STATE_HOME/sagebrush, else ~/.local/state/sagebrush; made 0700 when missing. */
export function stateDir(env = process.env, { home = homedir() } = {}) {
  const base = env.XDG_STATE_HOME && env.XDG_STATE_HOME.startsWith("/") ? env.XDG_STATE_HOME : join(home, ".local", "state");
  const s = resolve(base, "sagebrush");
  fs.mkdirSync(s, { recursive: true, mode: 0o700 });
  fs.chmodSync(s, 0o700);
  return s;
}

/** identity.mjs's paths, under the state directory `s` (checkParents stops at `s`: the user's own directory). */
export function userPaths(s) {
  return Object.freeze({
    lock: join(s, "host.lock"),
    resetPending: join(s, "reset-pending"),
    keys: join(s, "keys"),
    identity: join(s, "identity"),
    top: s,
    restoreRoots: Object.freeze([join(s, "agents")]),
  });
}

// ---- the stop's save, and a held retry's save-only run (plans/held-save-retry.md, sagebrush-gpu#280) ------------------

/**
 * The stop's save in user mode (user-save.mjs stopSave), with its inputs read at the call: host.json (the sweep's flag,
 * the DEV key's), the sweep, the engine. `saveOnly`: a held retry's run (userSaveOnly), where a sweep that can't prove
 * the uid empty is exit 3 with no save (a save of a home still changing is never a retry's answer), and no key is
 * save_failed:"no_key". At the stop itself an unproven sweep still saves, and says so. `heldKey`, `keyNamed`: the
 * serving host's key and its binding check (hub.repoKey, hub.keyNamed), stopSave's.
 */
export async function userStopSave(o) {
  const { s, uid } = o;
  const hm = await import("./host-main.mjs");
  const cache = join(s, "backup-cache");
  try { fs.mkdirSync(cache, { recursive: true, mode: 0o700 }); } catch { /* (the engine says it) */ }
  let cfg = {}, configError = false;
  try { cfg = hm.readHostConfig(join(s, "host.json"), { rootUid: uid, extra: HOST_JSON_EXTRA }); } catch { configError = true; }
  const say = (x) => o.out(JSON.stringify({ v: 1, ...x }));
  // (the sweep spares the host lock's helper (o.lock.pid); a lock lost anyway means another run could save now: no save)
  const swept = await stopSweep({ cfg, uid, sweep: o.sweep ?? sweepUid, say, podUid: o.podUid ?? POD_UID, spare: Number.isSafeInteger(o.lock?.pid) ? [o.lock.pid] : [] });
  if (o.lock && typeof o.lock.held === "function" && !o.lock.held()) { say({ save_failed: "error", reason: "lock_lost" }); return { code: 3, lockLost: true }; }
  // (a held retry saves only a home proven still: an opted-in sweep that didn't prove it (unproven, or refused for this
  //  uid) is exit 3, before anything else is looked at; only then the stop's gate (o.gate))
  if (o.saveOnly && swept !== "off" && swept !== "proven") { say({ containment: "unproven" }); return { code: 3 }; }
  if (o.saveOnly && typeof o.gate === "function" && !o.gate()) { say({ save_failed: "not_restored" }); return { code: 4 }; }
  return stopSave({ s, home: o.home ?? homedir(), pin: o.pin, host: o.host, devRepoKey: cfg.dev_repo_key === true, configError, restored: o.restored,
    ...(Array.isArray(cfg.backup_exclude) ? { homeExcludes: cfg.backup_exclude } : {}),
    ...(typeof o.heldKey === "function" ? { heldKey: o.heldKey, keyNamed: o.keyNamed } : {}),
    saveOnly: o.saveOnly === true, uid, cache, toolCache: dirname(toolCacheRoot("claude", process.env, process.platform, o.home ?? homedir())), ...(o.shm ? { shm: o.shm } : {}), ...(o.isTmpfs ? { isTmpfs: o.isTmpfs } : {}), say,
    run: o.run ?? userBackupBinary(resolve(dirname(fileURLToPath(import.meta.url)), "../../.."), { uid, bin: o.backupBin ?? null }),
    every: o.every, clearEvery: o.clearEvery });
}

/**
 * Whether the recorded turn groups (<run>/groups.json) can be read as a list: none at all is readable (no turn ran);
 * one that's there but can't be read, or isn't a JSON list, is not (Procs would read it as empty).
 */
export function groupsRecordReadable(runDir, fsx = fs) {
  let text;
  try { text = fsx.readFileSync(join(runDir, "groups.json"), "utf8"); } catch (e) { return e?.code === "ENOENT"; }
  try { return Array.isArray(JSON.parse(text)); } catch { return false; }
}

/** <state>/last-stop.json: the stop's restored gate, exactly {"restored":true|false}. */
export const LAST_STOP_FILE = "last-stop.json";

/** Write the stop's gate, atomically (a 0600 temp file, made exclusively, then renamed over the last one). */
export function recordLastStop(s, { restored }, fsx = fs) {
  const tmp = join(s, `.${LAST_STOP_FILE}.${process.pid}`);
  try { fsx.unlinkSync(tmp); } catch { /* (none) */ }
  const fd = fsx.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  // (exactly 0600 whatever the umask: the reader takes no other mode)
  try { fsx.fchmodSync(fd, 0o600); fsx.writeSync(fd, JSON.stringify({ restored: restored === true })); fsx.fsyncSync(fd); } finally { fsx.closeSync(fd); }
  fsx.renameSync(tmp, join(s, LAST_STOP_FILE));
}

/** Clear the last stop's gate (a host's start: a gate is only ever this run's own stop's). */
export function clearLastStop(s, fsx = fs) { try { fsx.unlinkSync(join(s, LAST_STOP_FILE)); } catch { /* (none) */ } }

/** The one form of a gate that lets a held retry save: the writer's own bytes, exactly. */
const GATE_TRUE = '{"restored":true}';

/**
 * Read the stop's gate (the security review's L1): true only for this user's own regular file, not a link, mode exactly
 * 0600, holding exactly the writer's bytes {"restored":true}, read with a bound (a file that grows while read, or
 * any other text, duplicate keys included, is false). Anything else (missing, unreadable, another owner or mode,
 * {"restored":false}) is false: fails closed.
 */
export function readLastStop(s, { uid = process.getuid(), fsx = fs } = {}) {
  let fd;
  try { fd = fsx.openSync(join(s, LAST_STOP_FILE), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); } catch { return false; }
  try {
    const st = fsx.fstatSync(fd);
    if (!st.isFile() || st.uid !== uid || (st.mode & 0o777) !== 0o600 || st.size !== GATE_TRUE.length) return false;
    const buf = Buffer.alloc(GATE_TRUE.length + 1);
    let n = 0;
    for (let k; n < buf.length && (k = fsx.readSync(fd, buf, n, buf.length - n, n)) > 0;) n += k;
    return n === GATE_TRUE.length && buf.subarray(0, n).toString("latin1") === GATE_TRUE;
  } catch { return false; } finally { fsx.closeSync(fd); }
}

/**
 * `sagebrush-agent host --user save`: a held retry's one-shot save (plans/held-save-retry.md). It takes the host's lock
 * (held by another run: exit 3, {"save_failed":"error","reason":"locked"}), re-proves containment (the recorded turn
 * groups gone; the sweep when host.json opts in: unproven is exit 3, {"containment":"unproven"}), reads the stop's
 * restored gate (not true: save_failed:"not_restored", exit 4, no engine call), then saves as the stop does, with the
 * same stop.json and save.json, end lines and exits. It never says saved:null: no key is save_failed:"no_key".
 * Resolves the exit status.
 */
export async function userSaveOnly(s, o = {}) {
  const uid = o.uid ?? process.getuid();
  const write = o.out ?? ((l) => { process.stderr.write(`${l}\n`); });
  // (one end line, always: an early throw still says save_failed:"error" rather than leaving the agent to its ceiling)
  let ended = false;
  const out = (l) => { try { const j = JSON.parse(l); if ("saved" in j || "save_failed" in j || "containment" in j) ended = true; } catch { /* (passed on) */ } write(l); };
  const say = (x) => out(JSON.stringify({ v: 1, ...x }));
  const paths = userPaths(s);
  let lock;
  try { lock = await (o.takeOwnership ?? (await import("./identity.mjs")).takeOwnership)(paths, { rootUid: uid }); } catch (e) {
    // (the inputs are left for the run that holds the lock)
    say({ save_failed: "error", reason: e?.code === "in_progress" ? "locked" : "lock" });
    return 3;
  }
  // (once this run holds the lock, its inputs are its own: taken on every path, a refusal's too, so no credential or
  //  stop file outlives the run that was handed it. The save takes them itself; this takes whatever is left)
  const dropInputs = () => {
    try { takeFile(join(s, STOP_FILE), { uid }); } catch { /* (taken or refused) */ }
    const shm = o.shm ?? SHM_DIR;
    try {
      const canon = (p) => { try { return fs.realpathSync(p); } catch { return p; } };
      const home = canon(o.home ?? homedir()), sh = canon(shm);
      if (handoffOk(fs.lstatSync(shm), { uid, inHome: sh === home || sh.startsWith(`${home.replace(/\/$/, "")}/`) })) takeFile(join(shm, SAVE_FILE), { uid });
    } catch { /* (no handoff directory, or not ours: never touched) */ }
  };
  let lockLost = false;
  try {
    // (containment first: the recorded turn groups settled empty; a record that's there but can't be read, or isn't a
    //  list, proves nothing, so it is unproven, never "no turns")
    if (!(o.groupsReadable ?? groupsRecordReadable)(join(s, "run"))) { say({ containment: "unproven" }); return 3; }
    const procs = o.procs ?? new Procs(join(s, "run"));
    if (!procs.settle(null)) { say({ containment: "unproven" }); return 3; }
    let pin = null, host = null;
    try {
      const st = await (o.classify ?? classify)(paths, { machineId: userMachineId(s), brokerUid: uid, rootUid: uid });
      if (st.state === "PAIRED") { pin = st.pin; host = st.cert?.body?.host ?? null; }
    } catch { /* (no readable identity: no pin, so no key) */ }
    const every = o.every ?? ((fn, ms) => { const t = setInterval(fn, ms); t.unref?.(); return t; });
    const clearEvery = o.clearEvery ?? ((t) => clearInterval(t));
    const r = await userStopSave({ s, pin, host, restored: true, saveOnly: true, lock, uid, home: o.home, shm: o.shm, isTmpfs: o.isTmpfs, backupBin: o.backupBin,
      sweep: o.sweep, podUid: o.podUid, run: o.run, out, every, clearEvery, gate: () => readLastStop(s, { uid, fsx: o.fsx }) });
    lockLost = r.lockLost === true;
    return r.code;
  } catch {
    if (!ended) say({ save_failed: "error" });
    return 4;
  } finally {
    // (the inputs are taken only while this run still holds the lock: one that lost it may have a successor whose
    //  fresh inputs these now are)
    if (!lockLost && (typeof lock.held !== "function" || lock.held())) dropInputs();
    await lock.release();
  }
}

/** The machine id: /etc/machine-id's exact text when it has one, else <state>/machine-id, made once. */
export function userMachineId(s, { fsx = fs } = {}) {
  return () => {
    try { const t = fsx.readFileSync("/etc/machine-id", "utf8"); if (/^[0-9a-f]{32}\n?$/.test(t)) return t; } catch { /* none */ }
    const p = join(s, "machine-id");
    try { return fsx.readFileSync(p, "utf8"); } catch (e) { if (e?.code !== "ENOENT") throw e; }
    try { fsx.writeFileSync(p, `${randomBytes(16).toString("hex")}\n`, { flag: "wx", mode: 0o600 }); } catch (e) { if (e?.code !== "EEXIST") throw e; }
    return fsx.readFileSync(p, "utf8");
  };
}

/** The pinned systemd version's form, so the executor's qualification check passes where there is no systemd. */
export const NO_SYSTEMD_VERSION = `systemd ${QUALIFIED_MAJOR} (sagebrush-user-mode-no-systemd)\n`;
// (an argv: a non-empty command, then arguments that may be empty, as `bash -c ""`'s)
const argvOf = (v) => {
  if (!Array.isArray(v) || !v.length || v.length > 64 || typeof v[0] !== "string" || !v[0].length
    || !v.every((x) => typeof x === "string" && x.length <= 4096 && !x.includes("\0"))) throw new Error("argv");
  return v;
};
/** {NAME: value} over this process's environment: at most 64, names as shells take them, values at most 4096, no NUL. */
const envOf = (key) => (v) => {
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new Error(key);
  const e = Object.entries(v);
  if (e.length > 64 || !e.every(([k, x]) => /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(k) && typeof x === "string" && x.length <= 4096 && !x.includes("\0"))) throw new Error(key);
  return Object.freeze({ ...v });
};
const absPathOf = (v) => { if (typeof v !== "string" || !v.startsWith("/") || v.length > 4096 || v.includes("\0")) throw new Error("path"); return v; };
/**
 * backup_exclude: the home's entries the stop's save leaves out, each "~/<path>" (GPU layout C: ~/local, ~/.cache,
 * ~/team, ~/project; sagebrush-gpu#313 DESIGN.md 5.0). Literal paths below the home, each with everything beneath it:
 * no glob character or comma, no "." or ".." or empty segment, at most 64 of them.
 */
/** A terminal's environment from host.json: terminal_env, else kernel_env, else none (this process's own). */
export const terminalEnvOf = (cfg) => cfg?.terminal_env ?? cfg?.kernel_env ?? null;
/** The home links a start's restore puts back (home-links.mjs), from host.json: ~/local when local_link is set. */
export const homeLinksOf = (cfg) => (typeof cfg?.local_link === "string" ? [{ name: "local", target: cfg.local_link }] : []);
// (GPU layout C's ~/local link target, put back after a restore (home-links.mjs): /local/<one plain segment>)
const localLinkOf = (v) => {
  if (typeof v !== "string" || v.length > 256 || !/^\/local\/[^/\0-\x1f\x7f]+$/.test(v) || v === "/local/." || v === "/local/..") throw new Error("local_link");
  // (a component Linux takes: well-formed, at most 255 bytes)
  if (!v.isWellFormed() || Buffer.byteLength(v.slice("/local/".length)) > 255) throw new Error("local_link");
  return v;
};
// (no control character or malformed UTF-16, which no path the request takes has; no segment with leading or
//  trailing whitespace: gitignore-style matching strips trailing spaces, so "~/foo " would
//  exclude ~/foo, a different path)
const homeRelListOf = (v) => {
  if (!Array.isArray(v) || v.length > 64) throw new Error("backup_exclude");
  for (const x of v) {
    if (typeof x !== "string" || x.length > 256 || !x.startsWith("~/") || /[*?[\]{}\\!,\0-\x1f\x7f]/.test(x) || !x.isWellFormed()) throw new Error("backup_exclude");
    if (x.slice(2).split("/").some((seg) => seg === "" || seg === "." || seg === ".." || seg !== seg.trim())) throw new Error("backup_exclude");
  }
  return Object.freeze([...v]);
};
/** What host scope reads when `dev_engine_without_grant` applies: host_engine, and nothing else. */
export const DEV_ENGINE_GRANT = Object.freeze({ host_engine: true });
/**
 * The grant body host scope is decided by (channel/accept.mjs hostScopeAllowed, at the listener's accept and for the
 * engine): the host's current verified grant when it has one, always; with none at all, DEV_ENGINE_GRANT only when
 * host.json's `dev_engine_without_grant` is true AND the host's audience is the dev audience; else null. A person's
 * grant, even one with host_engine off, always wins, and `allowHostScope: false` still narrows (hostScopeAllowed).
 */
export function scopeGrantOf(grant, devEngineWithoutGrant, aud) {
  if (grant !== null && grant !== undefined) return grant;
  return devEngineWithoutGrant === true && aud === DEV_AUD ? DEV_ENGINE_GRANT : null;
}

/**
 * host.json's user-mode keys: `listen` (listener.mjs), `allowHostScope` (false: no host-scope browser sessions here),
 * and the remote kernel's and terminal's: kernel_cmd and terminal_cmd (argv), kernel_env ({NAME: value}, over this
 * process's environment), kernel_workdir and terminal_bun (absolute paths), kernel_session_idle_ms (0 to 7 days).
 */
export const HOST_JSON_EXTRA = Object.freeze({
  listen: (v) => { parseListen(v); return v; },
  allowHostScope: (v) => { if (typeof v !== "boolean") throw new Error("allowHostScope"); return v; },
  dev_page_origins: (v) => { parseDevPageOrigins(v); return v; },
  kernel_cmd: argvOf,
  terminal_cmd: argvOf,
  kernel_env: envOf("kernel_env"),
  // (the terminal's own variables over this process's environment; without it, a terminal gets kernel_env, so a GPU
  //  machine's CUDA variables reach its shells as well as its kernel)
  terminal_env: envOf("terminal_env"),
  kernel_workdir: absPathOf,
  backup_exclude: homeRelListOf,
  local_link: localLinkOf,
  // (the host's browser ways in, published as its signed candidates list: candidates-publish.mjs)
  candidates: browserCandidatesOf,
  terminal_bun: absPathOf,
  kernel_session_idle_ms: (v) => { if (!Number.isSafeInteger(v) || v < 0 || v > 7 * 86_400_000) throw new Error("idle"); return v; },
  // (DEV ONLY: a start's restore and a stop's save may take the repository key from <state>/repo.key when the host
  //  holds none put over the repokey stream, and only on a dev-audience host, user-save.mjs repoKey; a PROD host never
  //  reads it)
  dev_repo_key: (v) => { if (typeof v !== "boolean") throw new Error("dev_repo_key"); return v; },
  // (DEV ONLY, a stopgap: host-scope sessions and the host engine for the owner while this host has NO grant at all;
  //  only on a dev-audience host (scopeGrantOf). Off by default)
  dev_engine_without_grant: (v) => { if (typeof v !== "boolean") throw new Error("dev_engine_without_grant"); return v; },
  // (a pod's host only, written by the pod agent: the stop kills every other process of this uid before the save, pod
  //  plan N2. Never on by default: a user-mode host anywhere else must not kill its user's processes)
  stop_sweep: (v) => { if (typeof v !== "boolean") throw new Error("stop_sweep"); return v; },
  // (a pod's host only, written by the pod agent: the start restores the home before serving, user-restore.mjs)
  start_restore: (v) => { if (typeof v !== "boolean") throw new Error("start_restore"); return v; },
  // (DEV ONLY: what the start's restore takes as the binding on a dev-audience host, "never" or { repo_id }, in place
  //  of the chain's (hub.binding); a PROD host never reads it)
  dev_binding: (v) => {
    if (v === "never" || (v && typeof v === "object" && !Array.isArray(v) && Object.keys(v).join() === "repo_id" && /^[0-9a-f]{64}$/.test(v.repo_id))) return v;
    throw new Error("dev_binding");
  },
  // (the pod agent's copy of the host's (project, machine), from the enroll answer: only ever CHECKED against the verified
  //  certificate's placement (repo-key.mjs ownPlacement); a DEV-audience host alone may use it without one)
  project: (v) => { if (typeof v !== "string" || !REPO_ID_PART.test(v)) throw new Error("project"); return v; },
  machine: (v) => { if (typeof v !== "string" || !REPO_ID_PART.test(v)) throw new Error("machine"); return v; },
});

/** How long the drain waits for every engine's group to be gone: TERM at 2 s, KILL 2 s later, and a margin. */
export const ENGINE_DRAIN_MS = 8_000;
/**
 * The host's drain (the grant reader's end): the listener closed first, then the kernel sessions stopped (each page
 * closed "the host is stopping") and every engine's leader (named sessions, private kernels, terminals) awaited until
 * its group is gone, then every turn's group killed and proven gone, then the grant reader. Returns { proven }: false
 * if a turn's or an engine's group wasn't proven gone.
 */
export async function drainHost({ listening, kernelTable, leaders, turns, stop, engineMs = ENGINE_DRAIN_MS }) {
  const l = await listening;
  try { if (l) await l.close(); } catch { /* (the drain runs whatever the listener's close did) */ }
  // (the listener's close ended every stream, so every engine child, private kernel and terminal alike, is on its way
  //  out; the named sessions' table is stopped now. Both are awaited before anything else: the host must not exit
  //  before the TERM and KILL timers have ended each engine's group, which an engine that ignores EOF needs)
  let enginesGone = true;
  try { enginesGone = (await kernelTable?.stop()) !== false; } catch { enginesGone = false; }
  if (leaders?.size) enginesGone = (await allWithin([...leaders], engineMs)) && enginesGone;
  // (a group whose wait timed out, before the drain or during it, is checked again here: still present, unproven)
  if (leaders?.stale?.size) {
    const pgids = [...leaders.stale];
    const gone = await Promise.all(pgids.map((pg) => groupEnded(pg, engineMs)));
    pgids.forEach((pg, i) => { if (gone[i]) leaders.stale.delete(pg); });
    enginesGone = gone.every(Boolean) && enginesGone;
  }
  const proven = turns.drain(15_000);
  if (stop) await stop();
  return { proven: (await proven) && enginesGone };
}

/**
 * Resolves at the first SIGTERM, and keeps a listener for the rest of the process's life: a second SIGTERM during the
 * stop's save is ignored, not the default death that would cut the save short (the agent's KILL still ends it).
 */
export function untilSigtermKept(proc = process) {
  return new Promise((r) => {
    const hold = setInterval(() => {}, 2 ** 30);
    proc.on("SIGTERM", () => { clearInterval(hold); r(); });
  });
}

/** The pod's member account (pod plan: the student's processes run as uid 1000). */
export const POD_UID = 1000;

/**
 * The stop's sweep, if this host may make it: only with host.json's stop_sweep on (the pod agent writes it), and only
 * as the pod's member uid, never as root (whose sweep would reach everything) or as any other user. Otherwise nothing
 * is killed. Unproven, the save still runs and the line says so. Returns what it did: "off", "refused", "proven" or
 * "unproven".
 */
export async function stopSweep({ cfg, uid, sweep, say, podUid = POD_UID, spare = [] }) {
  if (cfg?.stop_sweep !== true) return "off";
  if (uid === 0 || uid !== podUid) { say({ warning: "sweep_refused" }); return "refused"; }
  let r;
  try { r = await sweep({ uid, spare }); } catch { r = { proven: false }; }
  if (r?.proven === true) return "proven";
  say({ warning: "sweep_unproven" });
  return "unproven";
}

// ---- the agents' table ----------------------------------------------------------------------------------------------

/**
 * <state>/run/agents.json: { <agent>: { active, masked, config } } (config: the grant entry its unit was last written
 * for). "active" is the unit's enabled-and-running: it survives a host restart, as a systemd unit would.
 */
export class UserAgents {
  constructor(runDir) {
    this.runDir = runDir;
    fs.mkdirSync(runDir, { recursive: true, mode: 0o700 });
    let v = {};
    try { v = JSON.parse(fs.readFileSync(join(runDir, "agents.json"), "utf8")); } catch { v = {}; }
    this.t = Object.fromEntries(Object.entries(v && typeof v === "object" ? v : {}).filter(([k]) => isId(k)));
  }
  get(agent) { return (this.t[agent] ??= { active: false, masked: false, config: null }); }
  set(agent, patch) { Object.assign(this.get(agent), patch); writeDurable(this.runDir, "agents.json", JSON.stringify(this.t)); }
  active() { return Object.keys(this.t).filter((a) => this.t[a].active); }
}

/** The agents a unit name covers: the whole slice, one agent's slice, or its unit. */
function agentsOf(unit, agents) {
  if (unit === AGENT_SLICE) return Object.keys(agents.t);
  const m = /^sagebrush-agents?-([a-z2-7]{26})\.(service|slice)$/.exec(unit);
  return m && (unit === agentUnit(m[1]) || unit === agentSlice(m[1])) ? [m[1]] : [];
}

/**
 * The executor's effects in user mode (executor.mjs's fx: every one the Supervisor calls). `store`: the HostStore;
 * `adapters`: the audit stream's three; `agents`: UserAgents; `procs`: Procs; `turns`: TurnHost; `fenceDir`; `s`.
 * The agent's runtime (user-clis.mjs runtimeOf): its CLI and model, from <s>/runtimes.json or the grant's client.
 */
/**
 * The binary an agent's turns run (the coordinator's GO on install on first use): the pinned one, installed now on
 * first use, saying so as it goes (installing lines); or PATH's by the runtime's explicit opt-in. Which binary and
 * version run is a cli_bin line. A failure is a cli_error line with its closed code, and the start is refused
 * preflight_missing. A test seam's bins or spawnFn (which runs no binary) skip this: null, the seam's. `still()`: whether
 * the start is still on once the binary has resolved (not given up, fenced, masked or drained meanwhile); if not, no
 * cli_bin line (that binary never runs) and GIVEN_UP.
 */
export const GIVEN_UP = Symbol("given up");
export async function cliBinFor({ s, turns, agent, runtime, resolveCliFn = resolveCli, signal, still = () => true }) {
  if (turns.bins?.[runtime.cli] || turns.spawnFn) return null;
  const say = (rec) => {
    fs.mkdirSync(join(s, "agents", agent), { recursive: true, mode: 0o700 });
    appendLine(join(s, "agents", agent, "replies.jsonl"), `${JSON.stringify({ at: new Date().toISOString(), ...rec })}\n`);
  };
  let r;
  try {
    // (PATH's binary is asked its version from the agent's home, where its turns run)
    const home = turns.homeOf?.(agent), cwd = home && fs.existsSync(home) ? home : undefined;
    r = await resolveCliFn(runtime, { signal, ...(cwd ? { cwd } : {}), onProgress: (got, size) => say({ type: "installing", cli: runtime.cli, got, size }) });
  } catch (e) {
    const code = typeof e?.code === "string" && e.code.startsWith(`${runtime.cli}_`) && /^[a-z]+_(platform|cache|cache_noexec|download|archive|missing|version)$/.test(e.code) ? e.code : `${runtime.cli}_install`;
    say({ type: "cli_error", cli: runtime.cli, code, message: String(e?.message ?? e).slice(0, 2000) });
    throw new FleetError("preflight_missing", `user mode: ${runtime.cli} couldn't be used (${code})`);
  }
  if (!still()) return GIVEN_UP;
  say({ type: "cli_bin", cli: runtime.cli, bin: r.bin, version: r.version, source: r.source, ...(r.pinned_at ? { pinned_at: r.pinned_at } : {}), ...(r.stale ? { stale: true } : {}) });
  return r.bin;
}

/**
 * The agents that were active get their runners back at the host's start, as enabled units would come back: each with
 * the binary its start resolves (cliBinFor), never the CLI's name on PATH by default. One that can't be resolved
 * stays inactive, its cli_error said. Resolves when every one is settled.
 */
export function reactivateAgents({ s, agents, turns, fenceDir, resolveCliFn = resolveCli }) {
  const all = [];
  for (const a of agents.active()) {
    const runtime = runtimeOf(s, a, agents.get(a).config?.client);
    if (runtime === null || fenced(a, { dir: fenceDir })) continue;
    const still = () => !turns.drained && !fenced(a, { dir: fenceDir }) && agents.get(a).active && !agents.get(a).masked;
    all.push(cliBinFor({ s, turns, agent: a, runtime, resolveCliFn, still }).then((bin) => {
      if (bin !== GIVEN_UP && still()) turns.activate(a, runtime, bin);
    }, () => { /* (said in its cli_error line) */ }));
  }
  return Promise.all(all);
}

export function userEffects({ store, adapters = {}, agents, procs, turns, fenceDir, s, hub = null, caCheck = () => hasCaBundle(), resolveCli: resolveCliFn = resolveCli }) {
  // (an agent's channel sessions end with it: both its slots cleared and its live sessions closed, hub.retire)
  const retire = async (agent, why) => { turns?.endpoints?.close(agent); if (hub?.retire) await hub.retire(agent, why); };
  const home = (agent) => join(s, "agents", agent, "home");
  const stopAgent = (agent) => { turns.deactivate(agent); agents.set(agent, { active: false }); };
  return {
    ...adapters,
    systemdVersion: async () => NO_SYSTEMD_VERSION,
    brokerGen: async () => {},
    brokerRevoke: async (agent) => { await retire(agent, "revoked"); },
    publishMap: async () => {},
    // (the executor's applied(N) acknowledgement, and with it the grant-change event: the live sessions are rechecked
    //  against grant N now, not at the next minute; not awaited, so the acknowledgement never waits on a chain read)
    sendAck: async (gen, ack) => {
      fs.mkdirSync(join(s, "acks"), { recursive: true, mode: 0o700 });
      writeDurable(join(s, "acks"), `${gen}.json`, JSON.stringify({ gen, ack }));
      if (hub) hub.grantChanged().catch(() => {});
    },
    provision: async (agent) => { fs.mkdirSync(home(agent), { recursive: true, mode: 0o700 }); },
    writeUnit: async (agent, _uid, ga) => { agents.set(agent, { config: ga }); return {}; },
    daemonReload: async () => {},
    mask: async (agent) => { agents.set(agent, { masked: true }); },
    unmask: async (agent) => { agents.set(agent, { masked: false }); },
    // Like systemctl start: a masked agent refuses; a fenced one isn't started (the unit's ConditionPathExists).
    start: async (agent, _ms, signal) => {
      const a = agents.get(agent);
      if (a.masked) throw new Error("masked");
      const runtime = runtimeOf(s, agent, a.config?.client);
      if (runtime === null) throw new FleetError("preflight_missing", "user mode: no valid runtime for this agent (runtimes.json or the grant's client)");
      // (codex uses the system's CA roots; without them it fails with an error that doesn't say so: refuse, saying so)
      if (runtime.cli === "codex" && !caCheck()) {
        fs.mkdirSync(join(s, "agents", agent), { recursive: true, mode: 0o700 });
        appendLine(join(s, "agents", agent, "replies.jsonl"), `${JSON.stringify({ at: new Date().toISOString(), type: "cli_error", cli: "codex", message: CA_HINT })}\n`);
        throw new FleetError("preflight_missing", CA_HINT);
      }
      if (fenced(agent, { dir: fenceDir })) return;
      // (already running: as systemctl start on an active unit, nothing more; its runner keeps the binary it was started
      //  with, so nothing is resolved or said again)
      if (turns.binOf(agent) !== null) { agents.set(agent, { active: true }); return; }
      // (the binary its turns run, resolved and said (cliBinFor); the runner activated only if the start is still on:
      //  not given up (signal), not fenced or masked meanwhile)
      const still = () => !signal?.aborted && !turns.drained && !fenced(agent, { dir: fenceDir }) && !agents.get(agent).masked;
      const bin = await cliBinFor({ s, turns, agent, runtime, resolveCliFn, signal, still });
      if (bin === GIVEN_UP || !still()) return;
      fs.mkdirSync(home(agent), { recursive: true, mode: 0o700 });
      agents.set(agent, { active: true });
      turns.activate(agent, runtime, bin);
    },
    isActive: async (agent) => agents.get(agent).active && turns.active(agent),
    stopUnit: async (agent, ms) => { stopAgent(agent); await procs.stop(agent, ms ?? 10_000); },
    procCount: async (agent) => procs.count(agent),
    freeze: async (agent) => { turns.pause(agent); },
    thaw: async (agent) => {
      if (!agents.get(agent).active) throw new Error("not active");
      turns.resume(agent);
    },
    // A deprovision pass: the agent's directory archived, its record completed (as deprovision.mjs does).
    deprovision: async (agent) => {
      await retire(agent, "deprovisioned");
      const from = join(s, "agents", agent);
      if (fs.existsSync(from)) { fs.mkdirSync(join(s, "archive"), { recursive: true, mode: 0o700 }); fs.renameSync(from, join(s, "archive", `${agent}-${Date.now()}`)); }
      const dp = store.deprovision, rec = dp.ensure(agent, store.registry.agent(agent));
      for (const step of STEPS.slice(rec.steps_done.length)) dp.markStep(agent, step);
      return { status: "done", step: null, reason: null };
    },
    purge: async () => ({ status: "purged" }),
    requalify: async () => ({ status: "requalified", rebound: [] }),
    // fence.mjs's systemd, over the agents' table and their process groups (synchronous, as systemctl is there).
    sys: {
      stop: (unit, ms) => {
        const list = agentsOf(unit, agents);
        for (const a of list) stopAgent(a);
        for (const a of list) procs.stopSync(a, ms);
      },
      jobs: () => [],
      cancel: () => {},
      activeAgentUnits: () => agents.active().map((a) => agentUnit(a)),
      rootUnits: () => [],
      procCount: (unit) => agentsOf(unit, agents).reduce((n, a) => n + procs.count(a), 0),
    },
  };
}

/** Containment in user mode: every recorded turn group killed and proven empty; no broker; no fence. */
export function userContainSys(procs, { ms = 15_000 } = {}) {
  return {
    stopAll: async () => ({ proven: await procs.stop(null, ms) }),
    stopBroker: async () => ({ proven: true }),
  };
}

/**
 * `host pair --user`'s seams for pair.mjs pairCommand: the invoking user as root and broker, the state directory's
 * paths, and a classify that makes the keys first on a state directory that has none (under pair's own lock).
 */
export function userPairDeps(s, { uid = process.getuid(), machineId = userMachineId(s) } = {}) {
  const paths = userPaths(s);
  return {
    uid: () => uid, rootUid: uid, paths, machineId, startHint: "sagebrush-agent host --user run",
    brokerAccount: () => ({ uid, gid: process.getgid?.() ?? uid }),
    classify: async (p) => {
      let st = await classify(p, { machineId, brokerUid: uid, rootUid: uid });
      if (st.state === "NO_KEYS") { firstBoot(p, { machineId, brokerUid: uid }); st = await classify(p, { machineId, brokerUid: uid, rootUid: uid }); }
      return st;
    },
  };
}

export { Procs, TurnHost, TurnMarks, sendLocal };

// ---- the daemon's dependencies ---------------------------------------------------------------------------------------

/**
 * hostRun's dependencies in user mode (host-main.mjs realDeps' shape). `s`: the state directory. Options: `fetch` (the
 * service's transport, for the chain sync and the grant reader: a test seam), `bins` ({ <cli>: binary }),
 * `uid`, `terminated`, `out`.
 */
export async function userDeps(s, { fetch, bins = {}, resolveCli: resolveCliFn = resolveCli, uid = process.getuid(), terminated, out, spawnFn, caCheck, listen: listenOverride, ephemeral = false, backupBin = null, shm, home, sweep = sweepUid, isTmpfs, podUid = POD_UID } = {}) {
  const hm = await import("./host-main.mjs");
  const { auditAdapters, auditHealth, ensurePrivateDir, openAuditStream } = await import("./audit-stream.mjs");
  const { HostStore } = await import("./host-store.mjs");
  const { Supervisor } = await import("./executor.mjs");
  const { ChainSync } = await import("./chain-sync.mjs");
  const { completeReset, dropOrphans, resetIdentity, takeOwnership } = await import("./identity.mjs");
  const paths = userPaths(s), machineId = userMachineId(s);
  const procs = new Procs(join(s, "run"));
  const agents = new UserAgents(join(s, "run"));
  const fenceDir = join(s, "fence");
  const hub = makeHub();
  // (the repository-key put's repository check, repo-check.mjs (ruling B): the put's hub hook, made once so its count of
  //  failed opens (K2) lasts the host's life)
  hub.checkRepo = repoChecker({ s, home: home ?? homedir(), uid, cache: join(s, "backup-cache"), ...(shm ? { shm } : {}), ...(isTmpfs ? { isTmpfs } : {}),
    say: (o) => deps.out(JSON.stringify({ v: 1, ...o })),
    run: userBackupBinary(resolve(dirname(fileURLToPath(import.meta.url)), "../../.."), { uid, bin: backupBin }) });
  // (each active agent's endpoint, and each turn's messaging tools: this same program's `host --user mcp`, over the
  //  agent's socket; answered by hub.agentSend once the listener has made it, `unavailable` before)
  const { agentEndpoints } = await import("./agent-endpoint.mjs");
  const endpoints = agentEndpoints({ stateDir: s, api: () => hub.agentSend ?? null, uid, log: (e) => deps.out(JSON.stringify({ v: 1, ...e })) });
  const mcp = { command: process.execPath, args: (socket) => [fileURLToPath(new URL("../../../bin/sagebrush-agent.mjs", import.meta.url)), "host", "--user", "mcp", "--socket", socket] };
  const turns = new TurnHost({ stateDir: s, procs, marks: new TurnMarks(join(s, "turns")), bins, homeOf: (a) => join(s, "agents", a, "home"), spawnFn, endpoints, mcp });
  // (the files stream, files-provider.mjs: the person's home for host scope, an agent's workspace for its own; a remote
  //  view only: nothing is mirrored or synced anywhere. An agent named is one the host knows, dispatch's own rule
  //  (hub.agentKnown, set by the listener: granted and not retired, running or stopped); with no listener, none)
  const { filesProvider } = await import("./files-provider.mjs");
  const { repliesProvider } = await import("./replies-provider.mjs");
  // (one agent's replies.jsonl, read only, for the person: replies-provider.mjs; who may open it is dispatch's)
  hub.providers.set("replies", repliesProvider({ stateDir: s, agentExists: (a) => hub.agentKnown(a) === true }));
  hub.providers.set("files", filesProvider({ root: () => homedir(), agentRoot: (a) => join(s, "agents", a, "home"), agentExists: (a) => hub.agentKnown(a) === true,
    log: (l) => (out ?? ((x) => { process.stderr.write(`${x}\n`); }))(JSON.stringify({ v: 1, files: l })) }));
  // (the remote kernel, its named sessions, and the terminal (kernel-provider.mjs, kernel-sessions.mjs,
  //  terminal-provider.mjs), from host.json's kernel_* and terminal_* keys. hub-streams opens them only for the owner's
  //  host-scope session with the grant's host engine on (decideOpen). A host.json that doesn't read registers neither,
  //  and says so (the host's own startup refuses such a file anyway, bad_config, as it does any bad key); the drain
  //  stops the sessions' children)
  const say = (o) => (out ?? ((x) => { process.stderr.write(`${x}\n`); }))(JSON.stringify({ v: 1, ...o }));
  let engineCfg = null, kernelTable = null;
  const engineLeaders = new Set(); // (every engine leader still alive: the drain waits on them)
  try { engineCfg = hm.readHostConfig(join(s, "host.json"), { rootUid: uid, extra: HOST_JSON_EXTRA }); } catch (e) {
    say({ warning: "engine_off", why: `host.json: ${String(e?.message ?? e).slice(0, 120)}` });
  }
  if (engineCfg) {
    const { kernelProvider } = await import("./kernel-provider.mjs");
    const { kernelSessions } = await import("./kernel-sessions.mjs");
    const { terminalProvider } = await import("./terminal-provider.mjs");
    const workdir = engineCfg.kernel_workdir ?? homedir();
    const ko = { cmd: engineCfg.kernel_cmd, env: engineCfg.kernel_env, workdir, log: (l) => say({ kernel: l }), leaders: engineLeaders };
    kernelTable = kernelSessions({ ...ko, idleMs: engineCfg.kernel_session_idle_ms });
    hub.providers.set("kernel", kernelProvider({ ...ko, sessions: kernelTable }));
    hub.providers.set("terminal", terminalProvider({ cmd: engineCfg.terminal_cmd, bun: engineCfg.terminal_bun, workdir, log: (l) => say({ terminal: l }), leaders: engineLeaders,
      ...(terminalEnvOf(engineCfg) ? { env: terminalEnvOf(engineCfg) } : {}) }));
  }
  // (the start's restore: host.json's start_restore, read when the start reaches it (under the lock, before serving), so
  //  a setting written before then is the one acted on; off, the start goes on with no restore line. The listener
  //  serves the restoring host (hostRun starts the inputs first): the binding is the chain's (hub.binding) and the key
  //  the one put over the repokey stream (hub.repoKey). DEV ONLY: a dev-audience host may still take the binding from
  //  host.json's dev_binding, and the key from its own repo.key when it holds none put)
  const userStartRestore = ({ pin, signal }) => {
    const say = (o) => deps.out(JSON.stringify({ v: 1, ...o }));
    // (a host.json that is there but can't be read can't say the restore is off: the start fails and never serves, so
    //  an empty home is never served, nor saved over the restore point. A missing one reads as every option off)
    let startCfg;
    try { startCfg = hm.readHostConfig(join(s, "host.json"), { rootUid: uid, extra: HOST_JSON_EXTRA }); } catch { say({ restore_failed: "error" }); return { code: 4 }; }
    if (startCfg.start_restore !== true) return { code: 0 };
    const devBinding = pin?.aud === DEV_AUD && startCfg.dev_binding !== undefined;
    let fromHub = false;
    const devKey = () => repoKey({ s, pin, devRepoKey: startCfg.dev_repo_key === true, uid, warn: () => {} });
    const key = () => { const k = hub.repoKey(); fromHub = k !== null; return k ?? devKey(); };
    return startRestore({ s, home: home ?? homedir(), uid, cache: join(s, "backup-cache"), ...(shm ? { shm } : {}), ...(isTmpfs ? { isTmpfs } : {}), say, signal,
      homeLinks: homeLinksOf(startCfg),
      binding: devBinding ? async () => startCfg.dev_binding : () => hub.binding(),
      repoKey: key,
      // (R3 for a key put, whatever the binding came from (a put needs the chain's binding); never for a DEV host's own
      //  repo.key, which no binding names)
      keyNamed: (k) => (fromHub ? hub.keyNamed(k) : "dev_key"),
      // (settles once a key is put, the DEV file appears, or the start is stopped)
      whenKey: () => new Promise((r) => {
        let t = null;
        const done = () => { if (t !== null) clearInterval(t); t = null; signal?.removeEventListener?.("abort", done); r(); };
        hub.whenRepoKey().then((k) => { k?.fill?.(0); done(); }, done);
        signal?.addEventListener?.("abort", done, { once: true });
        t = setInterval(() => { let k = null; try { k = devKey(); } catch { k = "bad"; } if (k instanceof Uint8Array) k.fill(0); if (k !== null || signal?.aborted) done(); }, 2000);
      }),
      run: userBackupBinary(resolve(dirname(fileURLToPath(import.meta.url)), "../../.."), { uid, bin: backupBin }),
      every: deps.every, clearEvery: deps.clearEvery });
  };
  const deps = {
    // (no realDeps(): it would build the root mode's effects, and its SIGTERM hold, on the way)
    paths, rootUid: uid, machineId,
    isRoot: () => process.getuid?.() === uid && uid !== 0,
    isLinux: () => process.platform === "linux",
    takeOwnership, classify, completeReset, resetIdentity, firstBoot, dropOrphans,
    host: { release: null, cliPath: {}, hostAddrs: [], quota: null },
    hostInfo: { ramMb: Math.floor(totalmem() / 2 ** 20), cpus: availableParallelism() },
    every: (fn, ms) => { const t = setInterval(fn, ms); t.unref?.(); return t; },
    clearEvery: (t) => clearInterval(t),
    wall: Date.now,
    sleep: (ms) => new Promise((r) => { setTimeout(r, ms); }),
    terminated: terminated ?? untilSigtermKept(),
    // (the start's restore, only when host.json's start_restore is on: user-restore.mjs)
    startRestore: ({ pin, signal }) => userStartRestore({ pin, signal }),
    // (whether host.json turns the start's restore off, for a stop that came before the restore was reached; null when
    //  it can't be read)
    restoreOff: () => { try { return hm.readHostConfig(join(s, "host.json"), { rootUid: uid, extra: HOST_JSON_EXTRA }).start_restore !== true; } catch { return null; } },
    // (the stop's save, user-save.mjs: after the SIGTERM drain, hostRun; to the machine's repository with the agent's
    //  save credential, the home excluding this state directory and the engine's cache)
    // (the key is the one the host holds, put over the repokey stream, checked against the chain's binding (R3))
    stopSave: async ({ pin, host, restored, lock }) => userStopSave({ s, pin, host, restored, lock, uid, home, shm, isTmpfs, backupBin, sweep, podUid,
      heldKey: () => hub.repoKey(), keyNamed: (k) => hub.keyNamed(k),
      out: (l) => deps.out(l), every: deps.every, clearEvery: deps.clearEvery }),
    // (the stop's restored gate, for a held retry's save-only run: plans/held-save-retry.md)
    recordStop: ({ restored }) => recordLastStop(s, { restored }),
    // (cleared by the host once it holds the lock: never while a save-only run might be reading it)
    clearStop: () => clearLastStop(s),
    out: out ?? ((l) => { process.stderr.write(`${l}\n`); }),
    brokerAccount: () => ({ uid, gid: process.getgid?.() ?? uid }),
    systemdVersion: async () => NO_SYSTEMD_VERSION,
    sys: userContainSys(procs),
    chownBroker: () => () => {},
    readConfig: () => {
      // (`listen`: the host listener's addresses, listener.mjs; absent, its default; [] turns it off)
      const c = hm.readHostConfig(join(s, "host.json"), { rootUid: uid, extra: HOST_JSON_EXTRA });
      if (c.lease === "on") throw Object.assign(new Error("user mode: the execution lease needs the launcher"), { config: true });
      return c;
    },
    adapters: {
      brokerGen: async () => {}, brokerRevoke: async () => {}, publishMap: async () => {},
      // (the effects' own sendAck replaces this one, userEffects: it also fires the grant-change event)
      sendAck: async (gen, ack) => { fs.mkdirSync(join(s, "acks"), { recursive: true, mode: 0o700 }); writeDurable(join(s, "acks"), `${gen}.json`, JSON.stringify({ gen, ack })); },
    },
    openAudit: async (id, { grantHashAt } = {}) => {
      ensurePrivateDir(fs, join(s, "audit"));
      const stream = await openAuditStream(id, { dir: join(s, "audit", id.host) });
      const unresolved = new Map();
      const adapters = auditAdapters(stream, { grantHashAt, onRecovered: (x) => { if (x.op === "grant.intake" && x.gen) unresolved.set(x.gen, { epoch: x.epoch, seq: x.seq }); } });
      return { adapters, stream, unresolved, get anchored() { return stream.anchored; }, health: () => auditHealth(stream), close: () => stream.close() };
    },
    unmaskBroker: async () => {},
    openStore: () => HostStore.open(join(s, "state")),
    effects: ({ store, adapters }) => {
      // (a turn left running by a host that ended without its drain is killed and proven gone before anything starts;
      //  the agents that were active get their runners back, as enabled units would come back)
      procs.stopSync(null, 15_000);
      reactivateAgents({ s, agents, turns, fenceDir, resolveCliFn });
      return userEffects({ store, adapters, agents, procs, turns, fenceDir, s, hub, resolveCli: resolveCliFn, ...(caCheck ? { caCheck } : {}) });
    },
    makeSupervisor: (o) => new Supervisor({ ...o, fenceDir, restoreState: () => null }),
    leaseQualified: async () => ({ ok: false, why: "user_mode" }),
    makeLease: null, leaseFetch: null, readPlan: () => null, pairOf: () => null,
    sleepReopenMs: null, restoreWorker: null, backupSnapshot: null,
    makeSync: (o) => new ChainSync({ ...o, ...(fetch ? { fetch } : {}) }),
    // The grant reader, and the turn host with it: both stop at the drain. A turn's CLI is this daemon's child, not a
    // unit that outlives it, so the drain kills every turn's group and proves it empty; unproven, the daemon exits 3.
    // x.restoring: the start restores the home first (hostRun starts the inputs before it, so the listener can take the
    // repo key): every stream open but the repokey put is refused, and no turn starts, until served() once it's restored.
    inputs: (x) => {
      const stop = hm.grantInputs(x, { pairsDir: join(s, "state", "transfers", "pairs"), grantsDir: join(s, "grants"), uid, ...(fetch ? { fetch } : {}) });
      hub.restoring = x.restoring === true;
      if (!hub.restoring) turns.start();
      // (the host listener, listener.mjs: started beside the grant reader, closed first at the drain)
      const listening = startHostListener(x, { s, agents, stop, out: (o) => deps.out(JSON.stringify({ v: 1, ...o })), hub, uid, listenOverride, ephemeral, endpoints, ...(fetch ? { fetch } : {}) })
        .catch((e) => { deps.out(JSON.stringify({ v: 1, warning: "listener_failed", code: e?.code ?? "error" })); return null; });
      // (the candidates publisher: host.json's ways in, signed and put to the fleet service, beside the grant reader;
      //  nothing when host.json names none, or can't be read)
      let publisher = null;
      try {
        const cfg = hm.readHostConfig(join(s, "host.json"), { rootUid: uid, extra: HOST_JSON_EXTRA });
        if (cfg.candidates?.length && x.cert?.hash && x.pin?.aud) {
          publisher = candidatesPublisher({ aud: x.pin.aud, origin: x.pin.aud, fleet: x.pin.fleet, host: x.cert.body.host, certHash: x.cert.hash,
            keys: x.keys, gen: () => x.store.grants.highwater.gen, browser: cfg.candidates, s, ...(fetch ? { fetch } : {}),
            say: (o) => deps.out(JSON.stringify({ v: 1, ...o })) });
          publisher.start();
        }
      } catch { /* an unreadable host.json publishes nothing; the grant reader and listener carry on */ }
      const both = async () => { await publisher?.stop(); return drainHost({ listening, kernelTable, leaders: engineLeaders, turns, stop }); };
      if (stop) Object.assign(both, { nudge: stop.nudge, pairOf: stop.pairOf, health: stop.health });
      both.served = () => { if (!hub.restoring) return; hub.restoring = false; turns.start(); };
      return both;
    },
    turns, procs, agents, stateDir: s, hub, kernelTable, engineLeaders,
  };
  return deps;
}

/**
 * A chain read's adoption with no executor: in memory only, and only of a state in which this host's certificate is
 * still valid (certValid rejects otherwise); anything else isn't adopted, so that read isn't fresh. o: { certValid(state)
 * (async, throws when invalid), swap(state) }. Returns a ChainSync's submit.
 */
export function memoryAdopter(o) {
  return async (op) => {
    const state = op?.kind === "chain-adopt" ? op.candidate?.state : null;
    if (!state) return { status: "refused" };
    try { await o.certValid(state); } catch { return { status: "revoked" }; }
    o.swap(state);
    return { status: "adopted" };
  };
}

/**
 * R3's binding check with a chain read of its own: a ChainSync from `snapshot` (the host's pinned state), adopting in
 * memory only (memoryAdopter: nothing is written, and a state that revokes this host is never adopted, so a revoked
 * host's read is never fresh), its signed reads made as this host. o: { snapshot, pin, host, signer, certValid,
 * placement() (ownPlacement), fetch }. Resolves keyNamedBy's keyNamed(key) over that one read.
 */
export async function freshKeyNamed(o) {
  const { ChainSync } = await import("./chain-sync.mjs");
  const { Freshness } = await import("./freshness.mjs");
  let sync = null;
  sync = new ChainSync({
    snapshot: o.snapshot, aud: o.pin.aud, fleet: o.pin.fleet, host: o.host, signer: o.signer, origin: o.pin.aud,
    // (the chain route takes any generation up to the host's current one: this read is about the chain only)
    gen: () => 1, ...(o.fetch ? { fetch: o.fetch } : {}),
    submit: memoryAdopter({ certValid: o.certValid, swap: (state) => sync.swap(state) }),
  });
  const binding = bindingReader({ freshness: new Freshness({ readChain: () => sync.sync() }), chain: () => sync.snapshot(), placement: o.placement });
  return keyNamedBy({ binding, placement: o.placement, fleet: o.pin.fleet });
}

/**
 * A serving host's R3 check (hub.keyNamed): each call a freshKeyNamed read from the host's pinned state NOW
 * (sync.snapshot()); the host's own sync is never run for it. o: freshKeyNamed's, with `sync` in place of `snapshot`.
 */
export function hostKeyNamed(o) {
  const { sync, ...rest } = o;
  return async (key) => (await freshKeyNamed({ ...rest, snapshot: sync.snapshot() }))(key);
}

/**
 * R3 for a key put over the repokey stream: keyNamed's answer, except that a binding naming another repository than the
 * one the key was put for (held(): { repo_id, key_fp } | null) is "other". Returns the wrapped keyNamed(key).
 */
export function heldRepoNamed(keyNamed, held) {
  return async (key) => {
    const n = await keyNamed(key);
    if (n && typeof n === "object" && n.binding?.repo_id !== held()?.repo_id) return "other";
    return n;
  };
}

/** The bound on a handshake's grant reread (one intake cycle: a read, at most a few verified generations). */
export const GRANT_REREAD_MS = 8_000;

/**
 * An agent this host knows, for host-scope chat and files: in the grant (`grant`, the current verified body) and not
 * retired here (`retiredWhy(agent)` null); running or stopped alike.
 */
export function agentKnownIn(agent, { grant, retiredWhy }) {
  return isId(agent) && !retiredWhy(agent) && !!grant?.agents?.some((a) => a.agent === agent);
}

/**
 * The hub: the channels' sessions, for whatever serves them (the inbox bridge, the remote kernel and terminal, host to
 * host). startHostListener fills in recheck, retire, sweep and engineOn once it listens.
 */
export function makeHub() {
  // The hooks a stream handler uses (remote kernel and terminal, dispatch): engineOn() (the current grant's host_engine
  // and the local switch), isOwnerLive(session) (B3: false once a recheck against the chain fails, or closed),
  // session.suspended (R3), onGrant(fn) (called after a grant is applied, once the listener has rechecked every session
  // against it: a grant turning host_engine off has closed every host-scope session by then).
  return {
    handlers: new Set(), sessions: new Set(), grantHandlers: new Set(),
    // (type -> (session) => { run(stream, meta), accept?(meta, type) }: what serves each stream type; hub-streams.mjs)
    providers: new Map(),
    on(fn) { this.handlers.add(fn); return () => this.handlers.delete(fn); },
    onGrant(fn) { this.grantHandlers.add(fn); return () => this.grantHandlers.delete(fn); },
    isOwnerLive: (sess) => sess?.closed === false && sess.ownerLive === true,
    engineOn: () => false, recheck: async () => {}, retire: async () => {}, sweep: async () => {},
    // (one session's record re-verified against the chain now: false, and the session's ownerLive cleared, when its
    //  signer is no longer an owner; the listener sets it. The default admits nothing to an engine)
    recheckOne: async () => false,
    // (an agent this host knows, as dispatch decides it; the listener sets it. The default knows none)
    agentKnown: () => false,
    // (the repo key, repo-key.mjs: the save's repoKey() (a copy, or null) and the restore's whenRepoKey(), from the one
    //  store the repokey stream fills; binding() is the chain's repo binding for this host, which the listener sets.
    //  The default is "stale": never a reason to init)
    repoKeys: keyStore(),
    repoKey() { return this.repoKeys.repoKey(); },
    whenRepoKey() { return this.repoKeys.whenRepoKey(); },
    binding: async () => "stale",
    // (R3, for the start's restore and the stop's save: whether the chain's binding, read again at a fresh chain head,
    //  still names a held key: { binding } | "stale" | "never" | "ended" | "other". The listener sets it; the default is
    //  "stale", so nothing is restored or saved on it)
    keyNamed: async () => "stale",
    // (true while the start restores the home: every stream open but the repokey put is refused, dispatch.mjs)
    restoring: false,
    async grantChanged() {
      try { await this.sweep(); } catch { /* (the sweep's own failure: the next one retries) */ }
      try { await this.recheck(); } catch { /* (the recheck's own failure: the minute loop retries) */ }
      for (const fn of this.grantHandlers) { try { fn(); } catch { /* (a handler's own failure) */ } }
    },
  };
}

/**
 * The host listener in user mode (listener.mjs): listen from host.json (or the default), admitting browsers of this
 * fleet whose agent's grant entry carries the `browser` right and is active here, and the fleet's other hosts by their
 * certificates; re-reading the chain and grant at every handshake and every minute while a session is live
 * (freshness.mjs; the grant through stop.reread(), the grant reader's own cycle). x: the inputs' context (hostRun's
 * serve: pin, cert, keys, sync, store, audit). Resolves the listener. With `listen` [] (a host that only dials out:
 * behind NAT, no tunnel) it binds nothing, but the dial path is the same: hub.peers, hub.dial, the peer messages and
 * the live set the minute loop rechecks (revocation and staleness close a dialed session, 4001), and close() ends every
 * dialed session and refuses a dial still pending.
 */
export async function startHostListener(x, { s, agents, stop, out, hub, uid, listenOverride, ephemeral = false, rereadMs = GRANT_REREAD_MS, endpoints = null, fetch }) {
  const hm = await import("./host-main.mjs");
  const { startListener, LISTEN_DEFAULT } = await import("./listener.mjs");
  const { Freshness } = await import("./freshness.mjs");
  const { verifyHostCert } = await import("../index.mjs");
  const cfg = hm.readHostConfig(join(s, "host.json"), { rootUid: uid, extra: HOST_JSON_EXTRA });
  const listen = listenOverride ?? cfg.listen ?? LISTEN_DEFAULT;
  const { pin, cert, keys, sync, store } = x;
  // (DEV ONLY: loopback page origins, refused outside the dev audience even when the listener is off; said once at
  //  start when any is set)
  const devPageOrigins = parseDevPageOrigins(cfg.dev_page_origins, pin.aud);
  const self = { host: cert.body.host, aud: pin.aud, fleet: pin.fleet };
  if (devPageOrigins.length) out({ dev_page_origins: devPageOrigins });
  // (at most one live session per peer host, accepted or dialed: host to host delivery dials through hub.peers too)
  hub.peers ??= peerSessions({ self, log: (e) => out({ listener: e }) });
  const grantNow = () => {
    const bytes = store.grants.currentBytes();
    return bytes ? hm.bodyOf(bytes) : null;
  };
  // (host scope's grant: the current one, or with none the DEV stopgap when host.json asks for it: scopeGrantOf)
  const devEngine = () => { try { return hm.readHostConfig(join(s, "host.json"), { rootUid: uid, extra: HOST_JSON_EXTRA }).dev_engine_without_grant === true; } catch { return false; } };
  const scopeGrant = () => scopeGrantOf(grantNow(), devEngine(), pin.aud);
  if (cfg.dev_engine_without_grant === true) out({ dev_engine_without_grant: pin.aud === DEV_AUD ? "on while this host has no grant" : "ignored: not a dev host" });
  // (an agent retired on this host, by the durable state alone: its registry state revoked or deleted, a deprovision
  //  record, or its transferred fence. A fence directory that can't be read fails closed)
  // (the transferred fence read strictly: absent (ENOENT, at any level) is no fence; present is transferred; any other
  //  error, an unreadable fence directory included, refuses. existsSync can't tell EACCES from absent)
  const transferredFence = (agent) => {
    if (!isId(agent)) return "fence_unreadable";
    try { return fs.statSync(join(s, "fence", "transferred", agent), { throwIfNoEntry: false }) === undefined ? null : "transferred"; } catch { return "fence_unreadable"; }
  };
  const retiredWhy = (agent) => {
    const st = store.registry?.agent?.(agent)?.state;
    if (st === "revoked" || st === "deleted") return st;
    if (store.deprovision?.record?.(agent)) return "deprovisioned";
    return transferredFence(agent);
  };
  // (an agent this host knows: in the current grant and not retired here, running or stopped; host-scope chat and files
  //  may name one, so the person can reach a stopped agent's inbox and workspace)
  const agentKnown = (agent) => agentKnownIn(agent, { grant: grantNow(), retiredWhy });
  hub.agentKnown = agentKnown;
  // (host.json `allowHostScope`: false is a local off-switch for host-scope sessions; it can only narrow the grant's)
  const allowHostScope = () => {
    try { return hm.readHostConfig(join(s, "host.json"), { rootUid: uid, extra: HOST_JSON_EXTRA }).allowHostScope !== false; } catch { return false; }
  };
  const live = (record, { scope } = {}) => {
    if (record.host_gen !== store.grants.highwater.gen) refuse("stale_generation", "the record's host_gen isn't the grant's");
    // (host scope names no agent: no agent grant to look up; its admission is the grant's host_engine, accept.mjs's)
    if (scope === "host") return;
    if (scope !== "agent") refuse("bad_form", "a session's scope");
    // (a retired agent is refused whatever its slots say: the durable state, not the channel store, decides)
    const why = retiredWhy(record.agent);
    if (why) refuse("not_granted", `the agent is retired here (${why})`);
    const g = grantNow();
    const entry = g?.agents?.find((a) => a.agent === record.agent);
    if (!entry || !entry.broker.includes("browser")) refuse("not_granted", "the agent's grant has no browser right");
    if (!agents.get(record.agent).active) refuse("not_granted", "the agent isn't active here");
  };
  // (a live browser's record against the chain now: a removed device or an ended binding fails it)
  const { HOST_SCOPE_KEY, openBrowserSession } = await import("../core/verify.mjs");
  const recheckRecord = async (sess) => { await openBrowserSession(sess.recordBytes, sess.suite, { aud: pin.aud, fleet: pin.fleet, chain: sync.snapshot(), now: Date.now() }); };
  const grantEntry = (agent) => grantNow()?.agents?.find((a) => a.agent === agent) ?? null;
  const peerLive = async (_cert, bytes) => { await verifyHostCert(bytes, { aud: pin.aud, fleet: pin.fleet, chain: sync.snapshot() }); };
  // (SEC B at b0faba2: the grant half of every re-read is the real grant reader's cycle, nudged and awaited within
  //  rereadMs, so a right revoked at the service but still in the local grant is gone before the live check reads it;
  //  no reader, a reader that throws or can't finish in time, or any status but current/applied: not fresh, refused)
  const readGrant = async () => {
    if (typeof stop?.reread !== "function") return { status: "fault", why: "no_grant_reader" };
    let t;
    const deadline = new Promise((r) => { t = setTimeout(() => r({ status: "transport", cls: "deadline" }), rereadMs); t.unref?.(); });
    try { return await Promise.race([Promise.resolve().then(() => stop.reread()).catch(() => ({ status: "transport", cls: "error" })), deadline]); } finally { clearTimeout(t); }
  };
  const freshness = new Freshness({ readChain: () => sync.sync(), readGrant });
  // (the channels' store, channel/accept.mjs: its own directory and lock under the state directory, held while listening)
  const { openChannelStore } = await import("../channel/accept.mjs");
  const { lockDir } = await import("./store.mjs");
  const dir = join(s, "channels");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  // (host to host messages, peer-messages.mjs: every peer session's frames, registered before any session can exist, and
  //  before the channels' lock is taken, so a failure here leaves nothing held)
  // (the outbox first: the delivery ledger keeps a local delivery whose outcome the outbox hasn't recorded yet)
  const { Outbox } = await import("./outbox.mjs");
  hub.outbox ??= new Outbox(s, { self: self.host });
  hub.peerMessages ??= peerMessages({
    self, stateDir: s, chain: () => sync.snapshot(), peerLive,
    ownGrant: () => { const b = store.grants.currentBytes(); return b ? { gen: store.grants.highwater.gen, body: hm.bodyOf(b) } : null; },
    ownGrantBytes: () => store.grants.currentBytes() ?? null,
    // (active and not retired here: a fenced or revoked agent receives nothing, whichever route its message came by)
    active: (a) => agents.get(a).active === true && !retiredWhy(a),
    keepLocal: (id) => hub.outbox?.keeps(id) === true,
    // (the turn marks read afresh at each check: the turn runner holds its own TurnMarks, whose acks this must see)
    marks: ledgerMarks(join(s, "turns")),
    syncChain: () => { Promise.resolve().then(() => sync.sync()).catch(() => {}); },
    audit: (line) => out({ peer: line }),
    // (receipts of this host's own messages: the sender's, once it exists)
    onReceipt: (sess, f) => hub.sender?.onReceipt(sess, f),
  });
  hub.handlers.add(hub.peerMessages.handler);
  // (also before the lock: this host's own messages to agents on other hosts, the outbox, and the sender that carries
  //  it over hub.peers and hub.dial, finding a host through peers.json (a lookup only: the dial verifies the
  //  certificate against the chain). A fresh sender each start: close() stops the one before.)
  const { sender } = await import("./sender.mjs");
  const { peersFile } = await import("./peer-resolve.mjs");
  const { signHostMessage, parseCanonical, signedBytes, sha256b64, SIGNED_MAX } = await import("../index.mjs");
  // (this host's grant: its generation, and the SHA-256 of its signed bytes, as a receiver's PeerGrants records it)
  const ownGrant = async () => {
    const bytes = store.grants.currentBytes();
    if (!bytes) return null;
    const env = parseCanonical(bytes, SIGNED_MAX);
    return { gen: store.grants.highwater.gen, digest: await sha256b64(signedBytes(env.type, env.signer, env.body)) };
  };
  hub.sender = sender({ self, outbox: hub.outbox, local: (m) => hub.peerMessages.local(m), localMany: (ms) => hub.peerMessages.localMany(ms), localDelivered: (id) => hub.peerMessages.localDelivered(id), resolve: peersFile({ stateDir: s, uid }), hub, sign: (body) => signHostMessage(body, { kind: "host", id: self.host, alg: "ed25519", key: keys.sign.key }, keys.sign),
    chain: () => sync.snapshot(), ownGrant, log: (e) => out({ sender: e }) });
  // (the agents' own sends and status reads, over their endpoints: the caller is the endpoint's agent, its rights read
  //  from the grant at each call)
  const { agentSend } = await import("./agent-send.mjs");
  // (installed only once the start has succeeded, below: an endpoint answers `unavailable` until then, and after a
  //  start that failed)
  const sends = agentSend({ self: self.host, outbox: hub.outbox, sender: { kick: (h) => hub.sender?.kick(h) }, grantEntry, active: (a) => agents.get(a).active === true && !retiredWhy(a) });
  const lock = await lockDir(dir);
  let L, channels;
  try {
    // (a store that can't be read refuses the start and leaves the lock free: a repaired store starts on the next try)
    channels = openChannelStore(dir, lock);
    L = await startListener({
    listen, ephemeral, self, devPageOrigins, encKey: keys.enc, cert, chain: () => sync.snapshot(), store: channels, live, currentGrant: scopeGrant, allowHostScope, recheckRecord, peerLive, freshness,
    onSession: (sess) => {
      // (the agent's grant entry now, for a frame layer's per-type policy; the session itself closes when the browser
      //  right or the agent goes, at the next recheck)
      if (sess.kind === "browser") sess.grant = () => (sess.scope === "agent" ? grantEntry(sess.record.agent) : null);
      // (a peer session that lost to one already held is closed, 4009, and never reaches a handler)
      if (sess.kind === "peer" && hub.peers.add(sess) !== sess) return;
      // (NAT mappings kept open, and a peer or a page gone silent, a half-open socket behind a proxy, is ended; a
      //  browser session also gets the streams layer's encrypted ctl keepalive, hub-streams.mjs KEEPALIVE_MS)
      keepAliveFor(sess);
      hub.sessions.add(sess);
      sess.onClose(() => hub.sessions.delete(sess));
      for (const fn of hub.handlers) { try { fn(sess); } catch { /* (a handler's own failure) */ } }
    },
    log: (e) => out({ listener: e }),
    });
  } catch (e) { await lock.release(); throw e; }
  const { hostScopeAllowed } = await import("../channel/accept.mjs");
  hub.engineOn = () => hostScopeAllowed(scopeGrant(), allowHostScope());
  hub.recheck = () => L.recheck();
  hub.recheckOne = async (sess) => {
    if (sess?.kind !== "browser" || sess.closed) return false;
    // (against the chain as it is once the check settles: a re-read that replaced the chain while the signature was being
    //  verified is checked again, repeating while it changes; the loop's last test is synchronous with the answer)
    try {
      for (let c = sync.snapshot(); ;) {
        await openBrowserSession(sess.recordBytes, sess.suite, { aud: pin.aud, fleet: pin.fleet, chain: c, now: Date.now() });
        const n = sync.snapshot();
        if (n === c) break;
        c = n;
      }
      return sess.ownerLive === true;
    } catch { sess.ownerLive = false; return false; }
  };
  // (an agent's retirement: its revocation, its deprovision, its removal from the grant or its transfer away clears
  //  BOTH of its slots, <agent> and <agent>#streams, and closes every live session in either, 4001)
  const { retireSlots } = await import("../channel/accept.mjs");
  hub.retire = async (agent, why) => {
    endpoints?.close(agent); // (its socket too: the agent's own sends end with it)
    const removed = retireSlots(channels, agent);
    let closed = 0;
    for (const sess of L.sessions()) if (sess.kind === "browser" && sess.scope === "agent" && sess.key === agent) { sess.close(4001); closed++; }
    if (removed.length || closed) out({ listener: { retired: agent, why, slots: removed.length, closed } });
  };
  // (the sweep, at every grant change: an agent with a slot that's no longer in the grant, or is fenced transferred)
  hub.sweep = async () => {
    const g = grantNow();
    const inGrant = new Set((g?.agents ?? []).map((a) => a.agent));
    const held = new Set(Object.keys(channels.get().agents).filter((k) => k !== HOST_SCOPE_KEY).map((k) => k.replace(/#streams$/, "")));
    for (const agent of held) {
      // (an unreadable fence retires no slot here: admission and the recheck refuse the agent's sessions meanwhile)
      const transferred = transferredFence(agent) === "transferred";
      if (!inGrant.has(agent)) await hub.retire(agent, "not_granted");
      else if (transferred) await hub.retire(agent, "transferred");
    }
    // (an agent's endpoint, whether or not it holds a channel slot: closed once the agent leaves the grant or is fenced)
    for (const agent of endpoints?.agents?.() ?? []) {
      if (!inGrant.has(agent) || transferredFence(agent) === "transferred") endpoints.close(agent);
    }
  };
  // (and once at the start: what was retired while the listener was down. A sweep that fails refuses the start, as a
  //  store that can't be read does: the listener closed and the lock released, so a repaired state starts on the next try)
  try { await hub.sweep(); } catch (e) { try { await L.close(); } catch { /* (closing) */ } await lock.release(); throw e; }
  // (the repo key, repo-key.mjs: the chain's binding for this host's own (project, machine), and the repokey stream that
  //  puts the key. The placement is the verified certificate's (none until certificates carry it: then only a DEV host
  //  uses host.json's ids, and a PROD host's answer is "stale"). The repository check is the backup's, hub.checkRepo,
  //  once it sets one: until then a put answers busy and stores nothing)
  const placement = () => ownPlacement({ placement: () => cert.body.placement ?? null, config: cfg, dev: pin.aud === DEV_AUD, log: out });
  hub.binding = bindingReader({ freshness, chain: () => sync.snapshot(), placement });
  // (R3: the binding read again for a held key, before the restore and before each save, and the key's fingerprint
  //  computed from its own bytes and compared with the binding's in full. Each check makes its own chain read from the
  //  host's pinned state (freshKeyNamed): never through the executor, which the stop's save comes after, and never
  //  joined to a read that began before the check. The binding is the chain's alone: the grant isn't read for it)
  const { verifyCertFor } = await import("./identity.mjs");
  // (and the binding must still name the repository the key was put for: a rotate to another repository that keeps the
  //  key names another key here, so nothing is saved to the old one and R4 drops the key until it is put for the new)
  hub.keyNamed = heldRepoNamed(hostKeyNamed({ sync, pin, host: self.host, signer: keys.sign, placement,
    certValid: (state) => verifyCertFor(x.certBytes, keys, pin, state), ...(fetch ? { fetch } : {}) }), () => hub.repoKeys.held());
  hub.providers.set("repokey", repoKeyProvider({
    self, encKey: keys.enc, chain: () => sync.snapshot(), placement, binding: () => hub.binding(), store: hub.repoKeys,
    checkRepo: (key, b) => (typeof hub.checkRepo === "function" ? hub.checkRepo(key, b) : Promise.reject(new Error("no repository check yet"))),
    log: out,
  }));
  // (the streams sessions: dispatch the gate on every open; the audit line to the host's output until the signed audit
  //  stream has a record kind for it)
  const { serveStreams } = await import("./hub-streams.mjs");
  const served = serveStreams(hub, { providers: hub.providers, agentExists: (a) => agentKnown(a), audit: (line) => out({ stream: line }), host: self.host });
  // (a dialed peer session, the same way as an accepted one: fresh first, then into the listener's live set (rechecked
  //  every minute: revocation and staleness close it, 4001), through hub.peers (one per peer host), then the handlers.
  //  Every host to host dial goes through here. Resolves the session, or null when it lost to one already held. The
  //  chain is read after the dial's own re-read, and adopt rechecks it once the handshake is done.)
  hub.dial = async (target) => {
    if (!(x.certBytes instanceof Uint8Array)) refuse("bad_form", "hub.dial: this host's certificate bytes");
    const sess = await L.adopt(await dialPeer({ self, encKey: keys.enc, certBytes: x.certBytes, target, chain: () => sync.snapshot(), peerLive, freshness }));
    if (hub.peers.add(sess) !== sess) return null;
    sess.keepalive();
    hub.sessions.add(sess);
    sess.onClose(() => hub.sessions.delete(sess));
    for (const fn of hub.handlers) { try { fn(sess); } catch { /* (a handler's own failure) */ } }
    return sess;
  };
  hub.sender.kick();
  const close = L.close.bind(L);
  hub.agentSend = sends;
  return Object.assign(L, { close: async () => { hub.agentSend = null; hub.sender?.stop(); served.stop(); await close(); await lock.release(); } });
}
