// Host supervisor (design: agent-autonomous-host-daemon-main r1.1, implementing host daemon r2.5 §1, §3.0, §3.1, §4, §7,
// §8): the daemon's main. Two short root commands, run by systemd or by the person, never by a shell:
//   sagebrush-agent host run              the daemon (sagebrush-supervisor.service)
//   sagebrush-agent host reset-identity   the reset (§3.3), with the daemon's unit stopped
// Each refusal is ONE line on stderr, {"v":1,"refused":"<reason>"} with a registered host reason, and exit status 3;
// the unit's RestartPreventExitStatus=3 keeps systemd from starting it again until the person does.
//
// `hostRun(d)` and `hostResetIdentity(d)` take every outside effect in `d` (the rows inject fakes; `realDeps()` wires
// the host). The order (r1.1 §2): preflight; the ownership lock; the pinned systemd, KEPT; classify once; contain when
// the state isn't PAIRED or the pin is bad (§2.1: the whole operation, retried every 10 s while unproven, never
// advancing and never exiting on its own); a bad pin refuses before any state action; then the state. PAIRED: orphans,
// the lease setting, the adapters (each refusal contained first), the broker's unmask, the store, the executor
// (lease off: `lease: null`, `restoreResume: null`; on, only when leaseQualified() holds: the lease machine and the
// restore resume, lease-on r1.6 §1), recovery, one chain sync, serving.
//
// The signing key is used in memory only: nothing here prints, records or throws a key or anything derived from one.

import fs from "node:fs";
import { availableParallelism, totalmem } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { FleetError, refuse } from "../bytes.mjs";
import { applyChainEntry, checkTransferForHost, deviceKey, verifyHostCert, verifyTransferReceipt } from "../index.mjs";
import { ChainSync, SYNC_EVERY_MS, SYNC_MS, chainAdopter } from "./chain-sync.mjs";
import { runArgv } from "./effects.mjs";
import { launcherRunner } from "./restore-adapters.mjs";
import { anyRestoreScope, restoreTicker, restoreWorkerSeam } from "./restore-wiring.mjs";
import { Supervisor } from "./executor.mjs";
import { realSystemd, stop as fencedStop } from "./fence.mjs";
import { verifyGrant } from "./grant.mjs";
import { hostSystemdPreflight } from "./host-preflight.mjs";
import { hostRecordsFromCert } from "./host-records.mjs";
import { HostStore } from "./host-store.mjs";
import { classify, completeReset, dropOrphans, firstBoot, hostPaths, resetIdentity, takeOwnership } from "./identity.mjs";
import { runHelper } from "./lease.mjs";
import { leaseDeps } from "./lease-client.mjs";
import { LeaseMachine } from "./lease-machine.mjs";
import { leaseQualified } from "./lease-qualified.mjs";
import { AUDIT_DIR, BACKUP_SNAPSHOT_DIR, GRANTS_DIR, BROKER_UNIT, BROKER_USER, HOST_CONFIG, HOST_STORE, SUPERVISOR_UNIT } from "./names.mjs";
import { auditAdapters, auditHealth, ensurePrivateDir, openAuditStream } from "./audit-stream.mjs";
import { AcceptedHint, GrantIntake, GrantPoller, PairFiles, grantReader } from "./grant-intake.mjs";
import { serveSnapshot, snapshotPending } from "./backup-snapshot.mjs";
import { expectedOf, readPlan } from "./restore-plan.mjs";
import { restoreReady } from "./restore-record.mjs";
import { RESUME_HELPER_MS, requestResume } from "./restore-resume.mjs";
import { brokerUidEmpty } from "./uid-proof.mjs";
import { hostEffects } from "./wiring.mjs";

/** The unproven containment's retry interval (r1.1 §2.1). */
export const CONTAIN_RETRY_MS = 10_000;
/** The initial chain sync's deadline: SYNC_MS for each of at most 4 pages (r1.1 §2 step 12). */
export const INITIAL_SYNC_MS = 4 * SYNC_MS;
/** The settings file's size bound (r1.1 §2 step 8). */
export const CONFIG_MAX = 4096;
/** The time `systemctl --version` may take (the start preflight's). */
export const SYSTEMD_MS = 10_000;
/** The effects' adapters, each owned by its own lane (G2): any missing refuses `preflight_missing`. */
export const ADAPTERS = Object.freeze(["appendIntent", "openIntents", "audit", "brokerGen", "brokerRevoke", "publishMap", "sendAck"]);
/** The three the host audit stream provides (audit-stream.mjs), opened only once every other adapter is present. */
export const AUDIT_ADAPTERS = Object.freeze(["appendIntent", "openIntents", "audit"]);

const TERM = Symbol("term");
const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;

/**
 * The host's settings, `/etc/sagebrush/host.json` (r2.5 §8; r1.1 §2 step 8): `{ lease: "off" | "on" }`. Absent, or no
 * `execution_lease`, is off. Read once by descriptor: no link, a regular file owned by `rootUid` with no group or other
 * write, at most CONFIG_MAX bytes, a JSON object whose only key may be `execution_lease`, "off" or "on". Anything else
 * throws (bad_form, `config: true`): the caller refuses `bad_config`. `extra`: { key: check(value) -> value } for the
 * keys a mode adds (the user mode's `listen`); each is returned, checked, under its own name.
 */
export function readHostConfig(path = HOST_CONFIG, { fsx = fs, rootUid = 0, extra = {} } = {}) {
  const bad = (why) => { throw Object.assign(new FleetError("bad_form", `host config: ${why}`), { config: true }); };
  let before;
  try { before = fsx.lstatSync(path); } catch (e) { if (e?.code === "ENOENT") return { lease: "off" }; bad("unreadable"); }
  if (!before.isFile()) bad("not a plain file");
  let fd;
  try { fd = fsx.openSync(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK); } catch { bad("unreadable"); }
  let text;
  try {
    const st = fsx.fstatSync(fd);
    if (!st.isFile() || st.dev !== before.dev || st.ino !== before.ino) bad("not the file looked at");
    if (st.uid !== rootUid || (st.mode & 0o022) !== 0) bad("not root's alone");
    if (st.size > CONFIG_MAX) bad("too large");
    const buf = Buffer.alloc(st.size);
    for (let off = 0; off < buf.length;) {
      const k = fsx.readSync(fd, buf, off, buf.length - off, off);
      if (k <= 0) bad("changed while read");
      off += k;
    }
    text = buf.toString("utf8");
  } finally { fsx.closeSync(fd); }
  let o;
  try { o = JSON.parse(text); } catch { bad("not JSON"); }
  if (o === null || typeof o !== "object" || Array.isArray(o)) bad("not an object");
  if (Object.keys(o).some((k) => k !== "execution_lease" && !Object.hasOwn(extra, k))) bad("an unknown key");
  const v = Object.hasOwn(o, "execution_lease") ? o.execution_lease : "off";
  if (v !== "off" && v !== "on") bad("an unknown execution_lease");
  const out = { lease: v };
  for (const [k, check] of Object.entries(extra)) if (Object.hasOwn(o, k)) { try { out[k] = check(o[k]); } catch { bad(`an invalid ${k}`); } }
  return out;
}

/** The daemon's unit file (r1.1 §1) for a release at the absolute path `release`. */
export function supervisorUnit(release) {
  if (typeof release !== "string" || !isAbsolute(release) || /[\s"'\\%$]/.test(release)) refuse("bad_form", "supervisor unit: the release must be a plain absolute path");
  const text = fs.readFileSync(new URL(`./units/${SUPERVISOR_UNIT}`, import.meta.url), "utf8");
  return text.replaceAll("@RELEASE@", release);
}

/** A grant's body from bytes accepted earlier (no checks: the executor's bodyOf). */
export const bodyOf = (bytes) => JSON.parse(Buffer.from(bytes).toString("utf8")).body;

/** The shared start: preflight (step 1), then the lock (step 2). Resolves { refused } or { broker, lock }. */
async function own(d) {
  if (!d.isRoot() || !d.isLinux()) return { refused: "preflight_missing" };
  const broker = d.brokerAccount();
  if (!broker || !Number.isSafeInteger(broker.uid) || broker.uid <= 0) return { refused: "preflight_missing" };
  try { return { broker, lock: await d.takeOwnership(d.paths, { rootUid: d.rootUid }) }; } catch (e) {
    if (e?.code === "in_progress") return { refused: "busy" };
    if (e?.code === "bad_form") return { refused: "identity_broken" };
    throw e;
  }
}

/**
 * `host run` (r1.1 §2). Resolves { code } once the daemon is done: 0 after a SIGTERM drain (or an idle FRESH/PAIRING
 * stop), 3 after a refusal or a SIGTERM during an unproven containment.
 */
/** How long a stopped start-restore is waited for (its engine call is killed at once; the move checks between entries). */
export const RESTORE_ABORT_MS = 10_000;

export async function hostRun(d) {
  const say = (o) => d.out(JSON.stringify({ v: 1, ...o }));
  const refused = (reason) => { say({ refused: reason }); return { code: 3, refused: reason }; };
  let termed = false;
  const term = d.terminated.then(() => { termed = true; return TERM; });

  /** One containment attempt (§2.1 steps 1–4), the whole operation; true only if every part is proven. */
  const attempt = async () => {
    let agents = false, broker = false;
    try { agents = (await d.sys.stopAll())?.proven === true; } catch { agents = false; }
    try { broker = (await d.sys.stopBroker())?.proven === true; } catch { broker = false; }
    return agents && broker;
  };
  /** Wait out the retry interval; false if SIGTERM came first (the unproven line is said once more). */
  const retryWait = async () => {
    say({ containment: "unproven" });
    const r = termed ? TERM : await Promise.race([d.sleep(CONTAIN_RETRY_MS), term]);
    if (r !== TERM) return true;
    say({ containment: "unproven" });
    return false;
  };
  /** Contain until proven; false only on SIGTERM while unproven. */
  const contain = async () => {
    for (;;) {
      if (await attempt()) return true;
      if (!(await retryWait())) return false;
    }
  };
  const containThenRefuse = async (reason, item) => {
    if (!(await contain())) return { code: 3, refused: null };
    if (item === undefined) return refused(reason);
    say({ refused: reason, item }); // (the qualification's failing item: a fixed token, never a path or value)
    return { code: 3, refused: reason };
  };
  const idle = async (state) => { say({ state }); await term; return { code: 0 }; };

  const o = await own(d);
  if (o.refused) return refused(o.refused);
  const { broker, lock } = o;
  let savePin = null, saveHost = null; // (a host that served: its pinned record, and its id, which tags each snapshot it saves)
  // (user mode's start-restore: whether the home is restored, so a stop may save it; a stop before that saves nothing,
  //  never a partly restored home over the snapshot it came from)
  let restoredOk = typeof d.startRestore !== "function", restoreTried = false;
  try {
    // (the last stop's gate is never this run's: cleared now that this host holds the lock, so a held retry's save-only
    //  run, which takes the same lock, never reads it half way through)
    if (typeof d.clearStop === "function") { try { d.clearStop(); } catch { /* (an old gate left: read as written) */ } }
    const r = await body();
    // (user mode's stop-and-save, plans/host-stop-save-protocol.md: after a SIGTERM's CLEAN drain only, the lock still
    //  held, it says the save's one end line and its exit is the run's. An unproven containment or a refusal (exit 3)
    //  starts no save: member processes may still be running. Root mode has no stopSave)
    if (!termed || typeof d.stopSave !== "function") return r;
    // (a stop before the restore was reached: when the host's restore is off (d.restoreOff(), read now), there was never
    //  going to be one, so the home is the member's own and is saved as without a restore; unknown (null), the save
    //  decides on its own config read)
    let restored = restoredOk;
    if (!restoredOk && !restoreTried && typeof d.restoreOff === "function") {
      const off = d.restoreOff();
      restored = off === true ? true : off === null ? undefined : false;
    }
    // (the gate recorded for a held retry's save-only run (plans/held-save-retry.md), whatever this stop does next: only
    //  a home known to be restored, or never to be, is true; a record that can't be written is read as not restored)
    if (typeof d.recordStop === "function") { try { d.recordStop({ restored: restored === true }); } catch { /* (fails closed) */ } }
    if (r.code !== 0) return r;
    return await d.stopSave({ pin: savePin, host: saveHost, restored, lock });
  } finally { await lock.release(); }

  async function body() {
    const pinBad = (await hostSystemdPreflight(d.systemdVersion, SYSTEMD_MS)) !== null; // kept, not acted on yet
    const id = await d.classify(d.paths, { machineId: d.machineId, brokerUid: broker.uid, rootUid: d.rootUid });
    if ((id.state !== "PAIRED" || pinBad) && !(await contain())) return { code: 3, refused: null };
    if (pinBad) return refused("qualify_required");
    switch (id.state) {
      case "RESETTING": {
        for (;;) {
          try { await d.completeReset(d.paths, d.sys, { rootUid: d.rootUid }); break; } catch (e) {
            if (e?.code === "bad_form") return refused("identity_broken");
            if (e?.code !== "not_empty") throw e;
            if (!(await retryWait())) return { code: 3, refused: null };
          }
        }
        d.firstBoot(d.paths, { machineId: d.machineId, brokerUid: broker.uid, chown: d.chownBroker(broker) });
        return await idle("FRESH");
      }
      case "NO_KEYS":
        d.firstBoot(d.paths, { machineId: d.machineId, brokerUid: broker.uid, chown: d.chownBroker(broker) });
        return await idle("FRESH");
      case "FRESH": case "PAIRING": return await idle(id.state);
      case "REVOKED": return refused("host_ended");
      case "CLONE": return refused("clone_detected");
      case "PAIRED": return await paired(id);
      default: return refused("identity_broken");
    }
  }

  async function paired(id) {
    d.dropOrphans(d.paths, id.orphans);
    let config;
    try { config = d.readConfig(); } catch { return await containThenRefuse("bad_config"); }
    // The qualification, computed once here, before the setting is acted on (lease-on r1.6 §1, §2): no record, or any
    // binding that doesn't hold, refuses after containment, naming the failing item.
    let leaseOn = false;
    if (config.lease === "on") {
      let q;
      try { q = await d.leaseQualified(); } catch { q = { ok: false, why: "unreadable" }; }
      if (q?.ok !== true) return await containThenRefuse("lease_unqualified", typeof q?.why === "string" ? q.why : "unreadable");
      leaseOn = true;
    }
    // The audit adapters come from the stream (d.openAudit) unless all three are given. A refusal names what's missing,
    // as fixed adapter names; nothing is opened before it.
    const fromStream = typeof d.openAudit === "function" && !AUDIT_ADAPTERS.every((k) => typeof d.adapters?.[k] === "function");
    const missing = ADAPTERS.filter((k) => typeof d.adapters?.[k] !== "function" && !(fromStream && AUDIT_ADAPTERS.includes(k)));
    if (missing.length > 0) return await containThenRefuse("preflight_missing", missing.join(","));
    await d.unmaskBroker();
    const store = await d.openStore();
    const held = { audit: null };
    try { return await serve(id, store, leaseOn, fromStream, held); } finally {
      if (held.audit) await held.audit.close();
      await store.close();
    }
  }

  async function serve(id, store, leaseOn, fromStream, held) {
    const { pin, cert } = id;
    savePin = pin;
    saveHost = cert.body.host;
    let sup = null, endedNow, provenEnd = false, inputs = null;
    const ended = new Promise((r) => { endedNow = r; });
    const adoptions = [];
    // Only an adoption that PROVED its stop and committed ends the daemon as host_ended; one still proving it keeps
    // the daemon (and its lock) where it is until it proves or SIGTERM closes it.
    const submit = async (op) => {
      const p = sup.submit(op);
      if (op?.kind === "chain-adopt") adoptions.push(p);
      const r = await p;
      if (sup.revoked && r?.proven === true) { provenEnd = true; endedNow(); }
      // (a chain adoption may let a grant verify that didn't: the grant reader reads once more, slice B's nudge)
      if (op?.kind === "chain-adopt" && r?.status === "adopted" && typeof inputs?.nudge === "function") inputs.nudge();
      return r;
    };
    const sync = d.makeSync({ snapshot: id.chain, aud: pin.aud, fleet: pin.fleet, host: cert.body.host, signer: id.keys.sign,
      gen: () => store.grants.highwater.gen, submit, origin: pin.aud });
    // r2.5 §5: the snapshot read ONCE per call; the wall clock sampled at the call; a signer above the pin asks for a sync.
    const ctxAt = (state, now) => ({ aud: pin.aud, fleet: pin.fleet, host: cert.body.host, cert: cert.hash, now,
      resolveKey: (signer, _type, body) => deviceKey(state, signer, body?.chain_seq).raw, hostInfo: d.hostInfo });
    const verify = (bytes) => {
      const snap = sync.snapshot();
      try { return verifyGrant(bytes, ctxAt(snap, d.wall())); } catch (e) {
        if (e?.code === "device_unknown") sync.sync().catch(() => {});
        throw e;
      }
    };
    const chain = chainAdopter({ paths: d.paths, certBytes: id.certBytes, keys: id.keys, pin, sync, rootUid: d.rootUid, now: d.wall,
      grantValidAt: async (state, bytes, now) => verifyGrant(bytes, ctxAt(state, now)) });
    // The host audit stream (audit stream d1-d1r5): its records signed with the certified key, under this certificate,
    // at the pinned head; closed after the executor, before the store (paired's finally).
    // keyFor resolves the EXACT certificate a record names at the record's chain_seq (d1r1 H5): this identity's one
    // certificate, valid in the chain state at that seq (certified, its signer not removed), from the pinned entries.
    const validAt = fromStream ? await certValidity(id) : null;
    const audit = fromStream ? await d.openAudit({ fleet: pin.fleet, aud: pin.aud, host: cert.body.host, cert: cert.hash,
      chainSeq: () => sync.snapshot().seq, signer: id.keys.sign,
      keyFor: (c, seq) => {
        if (c !== cert.hash) refuse("bad_signature", "audit: a record under another certificate");
        if (validAt.get(seq) !== true) refuse("bad_signature", "audit: the certificate doesn't count at the record's chain_seq");
        return id.keys.sign.raw;
      } }, { grantHashAt: (g) => store.grants.hashAt(g) }) : null;
    held.audit = audit;
    // An unanchored stream (no externally trusted checkpoint yet, genesis included) is a visible warning, not a refusal
    // (ruling Dec 1 2026, under the Nov 30 scope cut; grant intake d1r8 N12/N13's hard refusal returns with the
    // upload-and-ack slice): the line here, and the stream's health, degraded_audit with its reason.
    // A stream that failed closed (a broken, corrupt or unverifiable record) is still a refusal: it refuses every widening
    // intent itself, and nothing is served over it.
    if (audit && audit.health?.()?.state === "fail_closed") return await containThenRefuse("audit_unavailable", "fail_closed");
    if (audit && audit.anchored !== true) say({ warning: "audit_unanchored" });
    const fx = d.effects({ store, bodyOf, host: d.host, adapters: audit ? { ...d.adapters, ...audit.adapters } : d.adapters });
    // Lease on (qualified): the lease machine, its requests signed with the certified key and sent to the pinned
    // origin, its chain read at each use; and the restore resume, its base frozen, its chain read per call (r1.6 §1).
    let lease = null, restoreResume = null;
    if (leaseOn) {
      const deps = leaseDeps({ aud: pin.aud, fleet: pin.fleet, signer: id.keys.sign, cert, chain: () => sync.snapshot(), origin: pin.aud,
        onChainBehind: () => { sync.sync().catch(() => {}); }, ...(d.leaseFetch ? { fetch: d.leaseFetch } : {}) });
      lease = d.makeLease({ verify: deps.verify, context: deps.context, sign: deps.sign, send: deps.send, submit: (op) => sup.submit(op) });
      const tagsOf = (a) => [...(store.registry.agent(a)?.tags ?? [])];
      const base = resumeBase({
        restoreState: (a) => { const plan = d.readPlan(); return plan === null ? "none" : d.restoreReady(a, tagsOf(a), expectedOf(plan)); },
        tagsOf, pairOf: (a) => (typeof inputs?.pairOf === "function" ? inputs.pairOf(a) : d.pairOf(a)), verifyTransferReceipt, checkTransferForHost, aud: pin.aud, fleet: pin.fleet,
        host: hostRecordsFromCert(store, cert), run: d.runHelper, node: process.execPath, main: d.resumeMain, ms: RESUME_HELPER_MS,
      });
      restoreResume = resumeRequester(base, () => sync.snapshot(), d.requestResume);
    }
    // The host restore's worker seam (restore e2e §3): hold for the lifecycle ops, dispatch for the timer below.
    const restoreWorker = d.restoreWorker ? d.restoreWorker({ store }) : null;
    // A backup run's snapshot (wiring r0.4 §1.1): the daemon owns the store, so it serves the run's request.
    const backupSnapshot = d.backupSnapshot ? d.backupSnapshot({ store }) : null;
    sup = d.makeSupervisor({ store, fx, verify, bodyOf, lease, restoreResume, chain, ...(restoreWorker ? { restoreWorker } : {}),
      ...(backupSnapshot ? { backupSnapshot } : {}) });
    // Recovery, then one chain sync (completed, failed, or past its deadline), each cut short by SIGTERM: a stop is
    // never held back by the sync's deadline, so the drain fits the unit's stop timeout.
    const stopping = term.then(() => TERM);
    const recovery = sup.recover().then(() => null);
    recovery.catch(() => {}); // (after SIGTERM the close ends it with Closing; before, a failure still throws below)
    if ((await Promise.race([recovery, stopping])) !== TERM) {
      await Promise.race([sync.sync().catch(() => null), d.sleep(INITIAL_SYNC_MS), stopping]);
    }
    let stopInputs = null, why, reopenTimer = null, dispatchTimer = null, snapshotTimer = null;
    if (termed) why = "term";
    else if (provenEnd) why = "ended";
    else {
      // The inputs (slice B's grant reader, among them): their stop is a function; it may carry nudge(), pairOf() and
      // served(). `restoring`: started before the start's restore, which they serve only the repo key's put (user mode).
      // (their stop runs once, whoever asks first: an early drain (a revocation) and the drain below share it)
      const startInputs = (restoring) => {
        sync.start({ first: SYNC_EVERY_MS });
        const raw = d.inputs ? d.inputs({ submit: (op) => sup.submit(op), pin, cert, certBytes: id.certBytes, keys: id.keys, sync, store, verify, audit, ...(restoring ? { restoring: true } : {}) }) : null;
        let ran = false, draining;
        stopInputs = typeof raw === "function" ? Object.assign(() => { if (!ran) { ran = true; draining = raw(); } return draining; }, raw) : raw;
        inputs = typeof stopInputs === "function" ? stopInputs : null;
      };
      const drainEarly = () => { if (typeof stopInputs === "function") { stopInputs(); inputs = null; } };
      // (user mode's start-restore, before anything is served or started: the home restored from the recorded snapshot,
      //  or the start fails and nothing is served; SIGTERM meanwhile ends it, and the stop saves nothing. The inputs are
      //  up first, restoring: the listener takes the repo key the restore waits for, and opens nothing else)
      if (!sup.revoked && typeof d.startRestore === "function") {
        startInputs(true);
        // (a SIGTERM, or a revocation proven meanwhile, stops the restore: it is aborted (its engine call too) and waited
        //  for, bounded, so nothing is still being moved into the home when the drain and the stop's save run)
        const stop = new AbortController();
        restoreTried = true;
        const restoring = Promise.resolve(d.startRestore({ pin, host: cert.body.host, signal: stop.signal })).catch(() => ({ code: 4 }));
        const r = await Promise.race([restoring, term.then(() => TERM), ended.then(() => "ended")]);
        if (r === TERM || r === "ended") {
          // (a revocation proven, now or while the restore's abort settles: the restoring inputs are drained at once)
          if (r === "ended") drainEarly();
          else ended.then(drainEarly);
          stop.abort();
          await Promise.race([restoring, d.sleep(RESTORE_ABORT_MS)]);
          why = r === TERM ? "term" : "ended";
        } else if (r?.code === 0) restoredOk = true;
        else why = "restore_failed";
        // (revoked meanwhile: the restoring inputs are drained now, as a revoked host has none; the drain below awaits it)
        if (sup.revoked && why === undefined) drainEarly();
      }
      // Revoked with its stop still unproven: nothing is served (no timer, no inputs); wait for the proof or SIGTERM.
      if (!sup.revoked && why === undefined) {
        if (restoreTried) inputs?.served?.();
        else startInputs(false);
        // The suspend gate's reopen (lease-on r1.5 §6.5, C8): once now, before serving, then every 2 minutes, in both
        // settings, as executor ops (a no-op unless the hook finished a suspend that isn't reopened yet).
        // The first reopen is raced with SIGTERM and the end: neither waits on it, and the drain's close cuts it short.
        let first = null;
        if (d.sleepReopenMs) {
          first = await Promise.race([sup.submit({ kind: "sleep-reopen", authority: "host" }).then(() => null, () => null),
            term.then(() => "term"), ended.then(() => "ended")]);
          if (first === null) reopenTimer = d.every(() => { sup.submit({ kind: "sleep-reopen", authority: "host" }).catch(() => {}); }, d.sleepReopenMs);
        }
        // The restore's dispatch, every restoreDispatchMs as an executor op: idle unless a begun, open restore has a set
        // to fill (at most one worker per host, started detached; restore-worker.mjs dispatchOnce).
        if (first === null && restoreWorker && d.restoreDispatchMs) {
          // (and, by the same timer, the agent sets' imports: files_validated to validated, R4-d2b §2). Coalesced: at most
          // one of each queued or running, whatever the number of ticks meanwhile.
          dispatchTimer = d.every(restoreTicker((x) => sup.submit(x)), d.restoreDispatchMs);
        }
        // A backup run's snapshot request, checked every backupSnapshotMs: served as one executor op when pending.
        if (first === null && backupSnapshot && d.backupSnapshotMs) snapshotTimer = d.every(snapshotTicker(backupSnapshot.pending, (x) => sup.submit(x)), d.backupSnapshotMs);
        if (first === null) say({ state: "PAIRED", serving: true });
        why = first;
      }
      why ??= await Promise.race([term.then(() => "term"), ended.then(() => "ended")]);
    }
    sync.stop();
    if (reopenTimer !== null) d.clearEvery(reopenTimer);
    if (dispatchTimer !== null) d.clearEvery(dispatchTimer);
    if (snapshotTimer !== null) d.clearEvery(snapshotTimer);
    // (the drain: no input starts anything new; the executor closes first, which refuses a submit still queued behind an
    // op that can't finish, e.g. an unproven stop; then each input's in-flight work settles, before the audit stream
    // closes, AUDIT A-H2)
    const drained = typeof stopInputs === "function" ? stopInputs() : null;
    await sup.close();
    // (an input whose in-flight work runs processes, user mode's turns, says whether it proved them gone)
    const inputsDone = await drained;
    if (inputsDone?.proven === false) { say({ containment: "unproven" }); return { code: 3, refused: null }; }
    // (a stop that comes before the inputs started (during recovery or the initial sync) has no drain to prove what a
    //  host before this one left running: where a save follows, containment is proven first, as at the start, or the
    //  run ends unproven with no save)
    if (drained === null && termed && typeof d.stopSave === "function" && !(await attempt())) { say({ containment: "unproven" }); return { code: 3, refused: null }; }
    // (a start whose restore failed: it said restore_failed, drained what it had started, and never served)
    if (why === "restore_failed") return { code: 4, refused: null };
    if (why === "ended") return refused("host_ended");
    // SIGTERM: an adoption that ended the certificate and was still proving its stop ends uncommitted at the close,
    // a SIGTERM during an unproven containment (§2.1): exit 3. One that proved it is host_ended.
    if (sup.revoked) {
      const done = await Promise.allSettled(adoptions);
      if (done.some((x) => x.value?.status === "revoked" && x.value.proven === true)) return refused("host_ended");
      say({ containment: "unproven" });
      return { code: 3, refused: null };
    }
    return { code: 0 };
  }
}

/** The daemon's grant input over the real transport and files (realDeps.inputs). Null without an audit stream. */
export function grantInputs({ submit, pin, cert, keys, sync, store, verify, audit }, { fetch, pairsDir = join(HOST_STORE, "transfers", "pairs"), grantsDir = GRANTS_DIR, uid = 0 } = {}) {
  if (!audit?.stream) return null;
  const intake = new GrantIntake({
    read: grantReader({ aud: pin.aud, origin: pin.aud, host: cert.body.host, signer: keys.sign, gen: () => store.grants.highwater.gen, ...(fetch ? { fetch } : {}) }),
    verify,
    verifyPair: (pair) => verifyTransferReceipt(pair, { aud: pin.aud, fleet: pin.fleet, chain: sync.snapshot() }),
    checkPair: (verified) => checkTransferForHost(verified, hostRecordsFromCert(store, cert)),
    host: { id: cert.body.host, fingerprint: cert.body.fingerprint },
    applied: () => { const h = store.grants.highwater; return { gen: h.gen, hash: h.gen > 0 ? store.grants.hashAt(h.gen) : null, applying: store.grants.pending().phase === "applying" }; },
    listedSince: (a) => store.grants.record(a)?.listed_since ?? null, superseded: (g) => store.grants.superseded(g),
    submit, stream: audit.stream, files: new PairFiles(pairsDir, { uid }), hint: new AcceptedHint(grantsDir),
  });
  for (const [gen, ref] of audit.unresolved ?? []) intake.noteUnresolved(gen, ref);
  const poller = new GrantPoller(intake);
  let stopped = false;
  const started = intake.recover().catch(() => {}).finally(() => { if (!stopped) poller.start(); });
  // (resolves only once the recovery and any cycle in flight have settled: nothing of the intake runs after it)
  const stop = async () => { stopped = true; await started; await poller.stop(); };
  stop.nudge = () => poller.nudge();
  stop.reread = () => poller.reread(); // (the listener's per-handshake grant reread: a nudged cycle, awaited)
  stop.pairOf = (a) => intake.pairOf(a);
  stop.health = () => intake.health();
  return stop;
}

/**
 * For each chain seq of the pinned entries: does this host's certificate count in the chain state at that seq (verified
 * there: certified at its own chain_seq, its signer enrolled and not removed at that seq)? A Map seq -> boolean.
 */
export async function certValidity({ entries, certBytes, pin }) {
  const out = new Map();
  if (!Array.isArray(entries)) return out;
  let state = null;
  for (let s = 0; s < entries.length; s++) {
    try { state = (await applyChainEntry(state, entries[s], { aud: pin.aud, fleet: pin.fleet })).state; } catch { break; }
    let ok = false;
    try { await verifyHostCert(new Uint8Array(certBytes), { aud: pin.aud, fleet: pin.fleet, chain: state }); ok = true; } catch { /* not at this seq */ }
    out.set(s, ok);
  }
  return out;
}

/** The restore resume's base keys (lease-on r1.6 §1): each the supervisor's, none a lease or a chain. */
export const RESUME_BASE_KEYS = Object.freeze(["restoreState", "tagsOf", "pairOf", "verifyTransferReceipt", "checkTransferForHost", "aud", "fleet",
  "host", "run", "node", "main", "ms"]);

/**
 * The restore resume's frozen base: exactly RESUME_BASE_KEYS. A `liveLease` or `verifyCtx` key (or any other) refuses
 * (bad_form): a lease reaches the resume only per call, from the executor, and the chain only per call, here.
 */
export function resumeBase(o) {
  const keys = o !== null && typeof o === "object" ? Reflect.ownKeys(o) : null;
  if (keys === null || keys.includes("liveLease") || keys.includes("verifyCtx")) refuse("bad_form", "restore resume: no lease or chain in the base");
  if (keys.length !== RESUME_BASE_KEYS.length || !RESUME_BASE_KEYS.every((k) => keys.includes(k))) refuse("bad_form", "restore resume: the base's keys");
  return Object.freeze({ ...o });
}

/**
 * The executor's restoreResume: `request(agent, extra)` takes EXACTLY `liveLease` (a function) from `extra` (C1): any
 * other key refuses (bad_form) before any effect, and `extra` is never spread over the base. The verification context
 * is built per call, with the chain read at that moment (H2(a)).
 */
export function resumeRequester(base, chainNow, request = requestResume) {
  if (!Object.isFrozen(base) || typeof chainNow !== "function" || typeof request !== "function") refuse("bad_form", "restore resume: bad wiring");
  return Object.freeze({
    request: async (agent, extra) => {
      const keys = extra !== null && typeof extra === "object" ? Reflect.ownKeys(extra) : null;
      if (keys === null || keys.length !== 1 || keys[0] !== "liveLease" || typeof extra.liveLease !== "function") {
        refuse("bad_form", "restore resume: only the live lease comes per call");
      }
      const liveLease = extra.liveLease;
      return request(agent, { ...base, liveLease, verifyCtx: { aud: base.aud, fleet: base.fleet, chain: chainNow() } });
    },
  });
}

/** `host reset-identity` (r1.1 §3). Resolves { code }: 0 done (NO_KEYS), 3 refused or unproven. */
export async function hostResetIdentity(d) {
  const say = (o) => d.out(JSON.stringify({ v: 1, ...o }));
  const o = await own(d);
  if (o.refused === "busy") { say({ refused: "busy", unit: SUPERVISOR_UNIT, next: "stop the unit first" }); return { code: 3, refused: "busy" }; }
  if (o.refused) { say({ refused: o.refused }); return { code: 3, refused: o.refused }; }
  try {
    try { await d.resetIdentity(d.paths, d.sys, { rootUid: d.rootUid }); } catch (e) {
      if (e?.code === "not_empty") { say({ containment: "unproven" }); return { code: 3, refused: null }; }
      if (e?.code === "bad_form") { say({ refused: "identity_broken" }); return { code: 3, refused: "identity_broken" }; }
      throw e;
    }
    say({ state: "NO_KEYS" });
    return { code: 0 };
  } finally { await o.lock.release(); }
}

/**
 * The containment's real effects (§2.1), for the broker uid `brokerUid`:
 * - stopAll: `all` raised and every agent slice stopped with the fenced stop, proven ("stopped and fenced");
 * - stopBroker: the broker unit runtime-masked, then stopped; proven only if it is inactive, masked-runtime, its cgroup
 *   is empty, and no process, user manager, linger file or session holds the broker's uid anywhere on the host.
 */
export function realContainSys(brokerUid, { run = runArgv, sys = realSystemd, stopAll = (o) => fencedStop({ all: true }, "all", o), uidEmpty = brokerUidEmpty, ms = 15_000 } = {}) {
  return Object.freeze({
    stopAll: async () => ({ proven: (await stopAll({ sys })).status === "stopped and fenced" }),
    stopBroker: async () => {
      const mask = await run(["systemctl", "mask", "--runtime", BROKER_UNIT], { ms });
      await run(["systemctl", "stop", BROKER_UNIT], { ms });
      const active = String((await run(["systemctl", "is-active", BROKER_UNIT], { ms })).stdout ?? "").trim();
      const enabled = String((await run(["systemctl", "is-enabled", BROKER_UNIT], { ms })).stdout ?? "").trim();
      const procs = sys.procCount(BROKER_UNIT, ms);
      const uid = await uidEmpty(brokerUid, { run, ms });
      return { proven: mask.code === 0 && ["inactive", "failed"].includes(active) && enabled === "masked-runtime" && procs === 0 && uid.empty === true };
    },
  });
}

/** /etc/machine-id's exact text, as the supervisor's identity marker hashes it (never trimmed). */
export const readMachineId = () => fs.readFileSync("/etc/machine-id", "utf8");

/** The broker's account from /etc/passwd: { uid, gid }, or null if there is none. */
export function brokerAccount({ fsx = fs, root = "" } = {}) {
  let text;
  try { text = fsx.readFileSync(`${root}/etc/passwd`, "utf8"); } catch { return null; }
  for (const line of text.split("\n")) {
    const f = line.split(":");
    if (f[0] === BROKER_USER && /^[0-9]+$/.test(f[2] ?? "") && /^[0-9]+$/.test(f[3] ?? "")) return { uid: Number(f[2]), gid: Number(f[3]) };
  }
  return null;
}

/**
 * Resolves at SIGTERM. It holds the process open until then: a signal listener alone keeps no event loop alive, and an
 * idle daemon (FRESH, PAIRING) has nothing else pending, so without this Node would end it at once.
 */
export function untilSigterm(proc = process) {
  return new Promise((r) => {
    const hold = setInterval(() => {}, 2 ** 30);
    proc.once("SIGTERM", () => { clearInterval(hold); r(); });
  });
}

/** The host's own wiring. */
export function realDeps() {
  const release = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
  const run = runArgv;
  const brokerUid = () => brokerAccount()?.uid ?? -1;
  const host = { release, cliPath: {}, hostAddrs: [], quota: null };
  return {
    paths: hostPaths(""),
    rootUid: 0,
    isRoot: () => process.getuid?.() === 0,
    isLinux: () => process.platform === "linux",
    brokerAccount: () => brokerAccount(),
    takeOwnership,
    systemdVersion: async (ms, signal) => {
      const r = await run(["systemctl", "--version"], { ms, signal });
      if (r.code !== 0) throw new Error("systemctl --version failed");
      return r.stdout;
    },
    machineId: readMachineId,
    classify,
    get sys() { return realContainSys(brokerUid()); },
    completeReset,
    resetIdentity,
    firstBoot,
    dropOrphans,
    chownBroker: ({ uid, gid }) => (p) => fs.chownSync(p, uid, gid),
    readConfig: () => readHostConfig(HOST_CONFIG),
    adapters: {}, // (G2: the broker and ack adapters land with their lanes; until then PAIRED refuses, naming them)
    // The intent and audit adapters: the host audit stream, opened at serve under the certificate.
    openAudit: async (id, { grantHashAt } = {}) => {
      // (one stream per host identity: a reset identity starts its own, and the old one stays as evidence)
      ensurePrivateDir(fs, AUDIT_DIR);
      const stream = await openAuditStream(id, { dir: join(AUDIT_DIR, id.host) });
      // (recovery's open grant.intake intents: the next intake of that gen reconciles them, slice B d1r4)
      const unresolved = new Map();
      const adapters = auditAdapters(stream, { grantHashAt, onRecovered: (x) => { if (x.op === "grant.intake" && x.gen) unresolved.set(x.gen, { epoch: x.epoch, seq: x.seq }); } });
      return { adapters, stream, unresolved, get anchored() { return stream.anchored; }, health: () => auditHealth(stream), close: () => stream.close() };
    },
    unmaskBroker: async () => {
      const r = await run(["systemctl", "unmask", "--runtime", BROKER_UNIT], { ms: 15_000 });
      if (r.code !== 0) throw new Error("the broker unit couldn't be unmasked");
    },
    openStore: () => HostStore.open(HOST_STORE),
    effects: (o) => hostEffects(o),
    makeSupervisor: (o) => new Supervisor(o),
    leaseQualified: () => leaseQualified(release),
    makeLease: (o) => new LeaseMachine(o),
    leaseFetch: null,
    readPlan: () => readPlan(),
    restoreReady,
    pairOf: () => null, // (the grant intake writes the pairs and brings their reader; until then no resume has a pair)
    runHelper: (argv, o) => runHelper(argv, o),
    resumeMain: fileURLToPath(new URL("./restore-resume-main.mjs", import.meta.url)),
    requestResume,
    sleepReopenMs: 120000,
    // The host restore's worker seam over the trusted launcher; its dispatch every 30 seconds.
    restoreWorker: ({ store }) => restoreWorkerSeam({
      store, launch: launcherRunner({ run: runArgv, launcher: `${release}/bin/sagebrush-agent-launch` }), mount: host.quota?.mount ?? "/", // (the same mount the host's effects use: wiring.mjs)
      main: fileURLToPath(new URL("./restore-worker-main.mjs", import.meta.url)),
      isActive: async (unit) => (await runArgv(["systemctl", "is-active", "--quiet", unit], { ms: 2000 }).catch(() => ({ code: 1 }))).code === 0,
      // Gone: systemd reports it inactive or unknown (a collected scope); unsure is never gone.
      isGone: async (unit) => {
        const r = await runArgv(["systemctl", "show", "-p", "ActiveState", "--value", unit], { ms: 2000 }).catch(() => null);
        return r?.code === 0 && ["inactive", ""].includes(String(r.stdout).trim());
      },
      killUnit: async (unit) => { await runArgv(["systemctl", "kill", "--signal=SIGKILL", unit], { ms: 2000 }).catch(() => {}); },
      anyWorker: anyRestoreScope({ run: runArgv }),
    }),
    restoreDispatchMs: 30000,
    // A backup run's snapshot request: checked every 5 seconds (wiring r0.4 §1.1), served under the store's lock.
    backupSnapshot: () => ({
      pending: () => snapshotPending(BACKUP_SNAPSHOT_DIR),
      serve: (store) => serveSnapshot(store, { dir: BACKUP_SNAPSHOT_DIR, root: HOST_STORE }),
    }),
    backupSnapshotMs: 5000,
    every: (fn, ms) => { const t = setInterval(fn, ms); t.unref?.(); return t; },
    clearEvery: (t) => clearInterval(t),
    makeSync: (o) => new ChainSync(o),
    host,
    hostInfo: { ramMb: Math.floor(totalmem() / 2 ** 20), cpus: availableParallelism() },
    // The grant reader and the pairs intake (slice B, G3): it starts after recovery's pair reconciliation; its stop
    // carries nudge() (after a chain adoption) and pairOf() (the restore resume's). Person ops attach later.
    inputs: (x) => grantInputs(x),
    wall: Date.now,
    sleep: (ms) => new Promise((r) => { setTimeout(r, ms); }),
    terminated: untilSigterm(),
    out: (s) => { process.stderr.write(`${s}\n`); },
  };
}

/**
 * The backup snapshot's timer tick, coalesced: a `backup-snapshot` op is submitted only when a request is pending and
 * none is queued or running already (a slow copy never piles up more of them).
 */
export function snapshotTicker(pending, submit) {
  let inFlight = null;
  return () => {
    if (inFlight !== null || !pending()) return;
    inFlight = Promise.resolve().then(() => submit({ kind: "backup-snapshot", authority: "host" })).catch(() => {}).finally(() => { inFlight = null; });
  };
}

/** User mode's commands (user-mode.mjs). */
const USER_COMMANDS = new Set(["run", "pair", "send", "reset-identity"]);

/**
 * Which host runs a command: "user" (the invoking user's host, no root and no systemd; user-mode.mjs) or "root". User
 * mode is the default path (the Dec 1 2026 ruling): `--user` anywhere after the command, SAGEBRUSH_HOST_MODE=user, or
 * one of its commands run by anyone but root. Root mode only when run as root or with SAGEBRUSH_HOST_MODE=root.
 */
export function hostMode(argv, { uid = process.getuid?.(), env = process.env } = {}) {
  const flag = argv.indexOf("--user");
  if ((flag >= 0 && flag <= 1) || env.SAGEBRUSH_HOST_MODE === "user") return "user";
  if (env.SAGEBRUSH_HOST_MODE === "root") return "root";
  return uid !== 0 && USER_COMMANDS.has(argv[0]) ? "user" : "root";
}

/** `sagebrush-agent host <command>`: resolves the exit status. */
export async function main(argv) {
  // (only the mode flag itself is taken out, the first --user before the command's operands: `send <agent> --user`
  //  sends the text "--user")
  if (hostMode(argv) === "user") { const i = argv.indexOf("--user"); return userMain(i >= 0 && i <= 1 ? argv.filter((_, j) => j !== i) : argv); }
  const [cmd, ...rest] = argv;
  // The person's restore commands (root console; R6-d1): one JSON line on stdout, no supervisor needed.
  // The console commands that run the backup binary: SIGINT, SIGTERM and SIGHUP abort the call in flight (its process
  // group killed) before any spawn can happen unbound; a later signal doesn't end the command mid-abort (init/run d3 §5.2).
  if (cmd === "restore" || cmd === "backup" || cmd === "pair") {
    const { installCommandSignals } = await import("./backup-binary.mjs");
    installCommandSignals(new AbortController());
  }
  if (cmd === "restore") {
    const { restoreCommand } = await import("./restore-cli.mjs");
    const out = await restoreCommand(rest);
    if (out.code === 2) { process.stderr.write(`${out.usage}\n`); return 2; }
    process.stdout.write(`${JSON.stringify(out.line)}\n`);
    return out.code;
  }
  // Set up backup on this host (init-run d6 §1: the code shown on the terminal), run it or show its status (wiring
  // r0.4 §1), or attach to an existing backup store without enabling backup (attach-d3): one JSON line out.
  if (cmd === "backup") {
    const out = rest[0] === "init" ? await (await import("./backup-init.mjs")).backupInitCommand(rest)
      : rest[0] === "run" || rest[0] === "status" ? await (await import("./backup-cli.mjs")).backupCommand(rest)
        : await (await import("./backup-attach.mjs")).backupAttachCommand(rest);
    if (out.code === 2) { process.stderr.write("usage: sagebrush-agent host backup attach [--discard] | backup init [--discard] | backup run | backup status  (attach's and init's input: one JSON object on stdin)\n"); return 2; }
    process.stdout.write(`${JSON.stringify(out.line)}\n`);
    return out.code;
  }
  // Pair this FRESH host with the person's fleet (host pairing d3): the code and fingerprints on the terminal, one JSON
  // line out; the daemon must be stopped (the ownership lock).
  if (cmd === "pair") {
    const out = await (await import("./pair.mjs")).pairCommand(rest);
    if (out.code === 2) { process.stderr.write(`${out.usage}\n`); return 2; }
    process.stdout.write(`${JSON.stringify(out.line)}\n`);
    return out.code;
  }
  if (!["run", "reset-identity"].includes(cmd) || rest.length !== 0) {
    process.stderr.write("usage: sagebrush-agent host run | reset-identity | pair [--fleet <fingerprint>] [--service <origin>] [--name <label>] | restore list | restore begin <snapshot> | restore status | restore retry <kind>-<id> | restore close | backup attach [--discard] | backup init [--discard] | backup run | backup status\n");
    return 2;
  }
  const d = realDeps();
  try {
    return (cmd === "run" ? await hostRun(d) : await hostResetIdentity(d)).code;
  } catch (e) {
    // (only the code, never the message: no path, value or key reaches the line)
    d.out(JSON.stringify({ v: 1, failed: e instanceof FleetError ? e.code : "error" }));
    return 1;
  }
}

const USER_USAGE = "usage: sagebrush-agent host --user run | save | revoke | pair [--fleet <fingerprint>] [--service <origin>] [--name <label>] | reset-identity | send <agent> <text> | mcp --socket <path>";

/** `sagebrush-agent host --user <command>` (user-mode.mjs): resolves the exit status. */
async function userMain(argv) {
  const [cmd, ...rest] = argv;
  const um = await import("./user-mode.mjs");
  if (process.getuid?.() === 0) { process.stderr.write("user mode runs as an ordinary user, not root\n"); return 2; }
  // (an agent's messaging tools, started by its CLI for a turn: agent-mcp.mjs over its endpoint socket; the host's
  //  state directory isn't read, the socket alone names the agent)
  if (cmd === "mcp" && rest.length === 2 && rest[0] === "--socket" && rest[1].startsWith("/")) {
    await (await import("./agent-mcp.mjs")).serveMcp({ socket: rest[1] });
    return 0;
  }
  const s = um.stateDir();
  if (cmd === "pair") {
    const { installCommandSignals } = await import("./backup-binary.mjs");
    installCommandSignals(new AbortController());
    const out = await (await import("./pair.mjs")).pairCommand(rest, um.userPairDeps(s));
    if (out.code === 2) { process.stderr.write(`${out.usage}\n`); return 2; }
    process.stdout.write(`${JSON.stringify(out.line)}\n`);
    return out.code;
  }
  if (cmd === "send" && rest.length === 2) {
    try { process.stdout.write(`${JSON.stringify({ v: 1, queued: um.sendLocal(s, rest[0], rest[1]) })}\n`); return 0; } catch (e) {
      process.stdout.write(`${JSON.stringify({ v: 1, refused: e?.code === "bad_form" ? "bad_form" : "outcome_unknown" })}\n`);
      return 1;
    }
  }
  // (a held retry's one-shot save, plans/held-save-retry.md: no serving, the stop's save with its end line, exit 0/3/4)
  if (cmd === "save" && rest.length === 0) return um.userSaveOnly(s);
  // (the host's own pairing revoked at the fleet service, then here: self-revoke.mjs; run after the host has stopped)
  if (cmd === "revoke" && rest.length === 0) return (await import("./self-revoke.mjs")).userRevoke(s, { paths: um.userPaths(s), machineId: um.userMachineId(s) });
  if (!["run", "reset-identity"].includes(cmd) || rest.length !== 0) { process.stderr.write(`${USER_USAGE}\n`); return 2; }
  const d = await um.userDeps(s);
  try {
    return (cmd === "run" ? await hostRun(d) : await hostResetIdentity(d)).code;
  } catch (e) {
    d.out(JSON.stringify({ v: 1, failed: e instanceof FleetError ? e.code : "error" }));
    return 1;
  }
}
