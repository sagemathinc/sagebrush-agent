// `sagebrush-agent host pair` (host pairing d2, d2r1, d3, d3r1, d3r2; the service side is auth's d3 and d3r1): a FRESH
// host asks the service for a pairing, shows the short code and its fingerprint on the console, waits for the person's
// approval in the app, then fetches the fleet's chain and writes its identity (pairWrite) — only after the fleet's
// genesis matches the fleet fingerprint the person gave BEFORE anything was sent (option B, mandatory).
//
// The attempt is a durable intent, `<identity>/pairing.json` (root 0600, written exclusively and fsynced with its
// directory before the first request, read no-follow): { v: 1, host, host_fp, origin, fleet_fp, created_ms, pairing? }.
// - host: this attempt's host id (a new one per attempt); host_fp: the fingerprint of (host, the host's own identity
//   keys), so a key reset can't resume it; origin: the service (its audience); fleet_fp: the anchor, normalized;
//   created_ms: the intent's first write.
// - Everything but `pairing` is immutable for the record's life: the rewrite that adds `pairing` refuses to change it.
// - On resume the record's values ARE the attempt: a different --fleet or --service is not_granted, nothing done.
// - The create is idempotent at the service per (host, sign_key): a resume with no `pairing` re-POSTs and gets the
//   same live pairing (a new code), its approved state, or expired.
// - A resume past created_ms + RESUME_HORIZON (or with the clock before created_ms) sends nothing: pairing_expired.
// - expired or not_found: the record is removed and the command reports it and exits; a new attempt is a new run (a
//   new host id, the anchor asked again), so a code never changes silently under the person.
// - The identity's write (pairWrite) deletes nothing, so a crash at any step leaves FRESH, PAIRING or PAIRED and the
//   rerun resumes the same attempt (d3r6). A pin already saved (PAIRING) never moves back: the chain fetched must
//   replay through it, else chain_fork and nothing written.
// - Nothing of a service reply is saved before the whole reply is checked (its numbers too); nothing touches the disk
//   before every argument is checked, a prompted fingerprint included (asked before the lock when no attempt is
//   visible); and the ownership lock is checked after every await, before every write.
// - No request before the intent and its directory entries are durable (d3r7): a new directory is made whole
//   (mkdirWhole), and the identity directory and its parent are fsynced before the first request of every run.
// - The chain read waits out a rate refusal (retry_after_s) or a transport failure inside CHAIN_DEADLINE_MS; the
//   service's head never goes back between pages, and the pin is at least the highest head it named.
// - Every request goes through one gate (d3r8): the signal and the ownership lock checked right before it is sent and
//   once its reply is in; the chain's deadline after each page and before the commit; the poll within the resume
//   horizon. Only a registered reason (schema/fleet/reasons.json) reaches the line; any other is outcome_unknown.
// - A PAIRED identity's leftover intent is reported paired only for the anchor and service this run names, and only
//   if the pinned fleet's genesis is that anchor. A malformed intent is refused with `reset-identity` named on the
//   terminal; the reset (and a first boot) removes it.
// Output: one JSON line of codes; the code and the fingerprints go only to the terminal.

import * as fs from "node:fs";
import { randomBytes } from "node:crypto";
import { hostname } from "node:os";
import { dirname, join } from "node:path";
import { FleetError, refuse, isId, newId, b64, unb64, enc } from "../bytes.mjs";
import { AUDIENCES } from "../envelope.mjs";
import { hostFingerprint, fleetFingerprint, showFingerprint } from "../core/verify.mjs";
import { replay as replayChain } from "../core/chain.mjs";
import { CHAIN_ENTRY_MAX, CHAIN_PAGE_BYTES, chainTarget, parseChainPage } from "../core/chain-service.mjs";
import { REASON_STATUS } from "../schemas.mjs";
import { signRequest } from "../request.mjs";
import { boundedGet } from "./chain-sync.mjs";
import { classify, hostPaths, pairWrite, takeOwnership, verifyCertFor } from "./identity.mjs";
import { exactKeys, mkdirWhole, realIo, writeDurable } from "./store.mjs";
import { readRegular } from "./restore-record.mjs";
import { commandSignal } from "./backup-binary.mjs";
import { brokerAccount, readMachineId } from "./host-main.mjs";

export const PAIRING = "pairing.json";
/** The local resume horizon (d3r2): at most half the service's 30-day tombstone retention, so a resume allowed to reach
 *  the service always lands while it still remembers the pairing (the same pairing, or expired, never a new one). */
export const RESUME_HORIZON_MS = 7 * 24 * 60 * 60 * 1000;
export const POLL_MS = 5000;
/** The longest a rate refusal's retry_after_s makes the poll wait (the pairing code lives 10 minutes). */
export const POLL_WAIT_MAX_MS = 10 * 60_000;
export const PAIR_ROUTE = "/api/fleet/v1/host/pair";
export const RESULT_ROUTE = "/api/fleet/v1/host/pair/result";
const REQUEST_MS = 15000;
const REPLY_MAX = 64 * 1024;
/** The chain a pairing reads, bounded as a whole (all of it is held for the replay): its entries and their pages'
 *  bytes together. A fleet's chain is its devices' enrollments and removals and its hosts' certifications: far below. */
export const CHAIN_ENTRIES_MAX = 16384;
export const CHAIN_BYTES_MAX = 32 * 1024 * 1024;
/** The chain read's overall deadline, from its first page: rate waits and transport retries stay inside it. */
export const CHAIN_DEADLINE_MS = 30 * 60 * 1000;
/** A live code's expiry, as the service gives it, is at most this far from this host's clock (it is 10 minutes ahead). */
export const EXPIRY_SLACK_MS = 24 * 60 * 60 * 1000;
const REFUSAL_MAX = 4096;
const MAX_INTENT = 2048;
const FP = /^[a-z2-7]{20}$/;
const NAME = /^[a-z0-9-]{1,32}$/;
const USAGE = "usage: sagebrush-agent host pair [--fleet <fleet fingerprint>] [--service <origin>] [--name <label>] [--no-tty]";

/** The expected fleet fingerprint as typed (any case; dashes and spaces dropped), or null if it isn't one. */
export function normalizeFleetFp(s) {
  if (typeof s !== "string") return null;
  const t = s.toLowerCase().replace(/[-\s]/g, "");
  return FP.test(t) ? t : null;
}
/** A fleet's fingerprint as the person compares it, normalized: showFingerprint of the genesis's exact bytes. */
export async function fleetFp(fleet, genesisBytes) {
  return normalizeFleetFp(showFingerprint(await fleetFingerprint(fleet, genesisBytes)));
}

const INTENT_KEYS = ["v", "host", "host_fp", "origin", "fleet_fp", "created_ms"];
const isIntent = (x) => (exactKeys(x, INTENT_KEYS) || (exactKeys(x, [...INTENT_KEYS, "pairing"]) && isId(x.pairing)))
  && x.v === 1 && isId(x.host) && typeof x.host_fp === "string" && x.host_fp.length > 0 && AUDIENCES.includes(x.origin)
  && typeof x.fleet_fp === "string" && FP.test(x.fleet_fp) && Number.isSafeInteger(x.created_ms) && x.created_ms >= 0;

/** The intent now on disk, or null. Root's (`uid`) 0600 regular file, closed shape; anything else refuses. */
export function readIntent(dir, { uid = 0, fsx = fs } = {}) {
  const p = join(dir, PAIRING);
  let st;
  try { st = fsx.lstatSync(p); } catch (e) { if (e?.code === "ENOENT") return null; throw e; }
  if (!st.isFile() || st.uid !== uid || (st.mode & 0o7777) !== 0o600) refuse("not_granted", "host pair: pairing.json isn't root's 0600 file");
  let x;
  try { x = JSON.parse(readRegular(p, MAX_INTENT, "pairing.json", fsx).toString("utf8")); } catch (e) {
    if (e instanceof FleetError) throw e;
    refuse("bad_form", "host pair: pairing.json isn't JSON");
  }
  if (!isIntent(x)) refuse("bad_form", "host pair: pairing.json isn't an intent");
  return x;
}

/**
 * The identity directory: root's 0700; when missing and `create`, made whole (mkdirWhole: 0700 before its name exists,
 * whatever the umask, and its parent fsynced), else false.
 */
function identityDir(dir, uid, fsx, { create = false, io = realIo } = {}) {
  try { fsx.lstatSync(dir); } catch (e) {
    if (e?.code !== "ENOENT") throw e;
    if (!create) return false;
    fsx.mkdirSync(dirname(dir), { recursive: true, mode: 0o755 });
    mkdirWhole(dir, 0o700, { fsx, io });
  }
  const st = fsx.lstatSync(dir);
  if (!st.isDirectory() || st.uid !== uid || (st.mode & 0o7777) !== 0o700) refuse("not_granted", "host pair: the identity directory isn't root's 0700");
  return true;
}

const exists = (path, fsx) => { try { fsx.lstatSync(path); return true; } catch (e) { if (e?.code === "ENOENT") return false; throw e; } };
const syncDir = (dir, io, fsx) => { const fd = fsx.openSync(dir, "r"); try { io.fsync(fd); } finally { io.close(fd); } };

/** The first intent's temporary name (never read as an intent; a stale one is removed before the next write). */
export const INTENT_TMP = `.${PAIRING}.tmp`;

/**
 * The intent's first write, published whole: written and fsynced at a temporary name, then hard-linked to its final
 * name, which never replaces an existing attempt (EEXIST refuses), then the temporary removed and the directory
 * fsynced. A crash at any point leaves either no pairing.json or a complete one, never an empty or partial one.
 */
export function writeIntent(dir, x, { io = realIo, fsx = fs } = {}) {
  if (!isIntent(x) || Object.hasOwn(x, "pairing")) refuse("bad_form", "host pair: not a first intent");
  const { O_WRONLY, O_CREAT, O_EXCL, O_NOFOLLOW } = fs.constants;
  const buf = enc(JSON.stringify(x) + "\n");
  const tmp = join(dir, INTENT_TMP);
  try { fsx.unlinkSync(tmp); } catch (e) { if (e?.code !== "ENOENT") throw e; }
  const fd = io.open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600);
  try {
    fsx.fchmodSync(fd, 0o600);
    for (let off = 0; off < buf.length;) { const k = io.write(fd, buf, off, buf.length - off); if (!(k > 0)) refuse("bad_form", "host pair: a short write"); off += k; }
    io.fsync(fd);
  } finally { io.close(fd); }
  try { fsx.linkSync(tmp, join(dir, PAIRING)); } catch (e) {
    if (e?.code === "EEXIST") refuse("in_progress", "host pair: another attempt's intent appeared; run it again");
    throw e;
  } finally { try { fsx.unlinkSync(tmp); } catch { /* removed next time */ } }
  syncDir(dir, io, fsx);
}

/** Add the service's pairing id (atomic, durable). Every earlier field stays exactly as it was. */
export function addPairing(dir, prev, pairing, { uid = 0, io = realIo, fsx = fs } = {}) {
  const now = readIntent(dir, { uid, fsx });
  if (now === null || INTENT_KEYS.some((k) => now[k] !== prev[k]) || Object.hasOwn(now, "pairing") || !isId(pairing)) {
    refuse("not_granted", "host pair: the intent changed under the attempt");
  }
  const next = { ...now, pairing };
  writeDurable(dir, PAIRING, JSON.stringify(next) + "\n", io, 0o600);
  syncDir(dir, io, fsx);
  return next;
}

/**
 * Remove the attempt's intent: only while `owned()` (the ownership lock still held; it throws otherwise), and only the
 * attempt `expected` names: the intent on disk must be that attempt (every immutable field, and its pairing id when
 * `expected` has one), else not_granted and nothing is removed. A runner that lost the lock never deletes another
 * owner's attempt.
 */
export function removeIntent(dir, expected, { owned, uid = 0, io = realIo, fsx = fs } = {}) {
  if (typeof owned !== "function") refuse("outcome_unknown", "host pair: no ownership to remove the intent under");
  owned();
  const now = readIntent(dir, { uid, fsx });
  if (now === null) return;
  if (INTENT_KEYS.some((k) => now[k] !== expected?.[k]) || (Object.hasOwn(expected, "pairing") && now.pairing !== expected.pairing)) {
    refuse("not_granted", "host pair: the intent on disk isn't this attempt's; left as it is");
  }
  try { fsx.unlinkSync(join(dir, PAIRING)); } catch (e) { if (e?.code !== "ENOENT") throw e; }
  syncDir(dir, io, fsx);
}

/** Read a response body, at most `max` bytes. */
async function readCapped(res, max) {
  const reader = res.body.getReader();
  const parts = [];
  let n = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      n += value.length;
      if (n > max) throw Object.assign(new Error("oversize"), { cls: "oversize" });
      parts.push(value);
    }
  } finally { reader.cancel().catch(() => {}); }
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/**
 * One POST to the service, bounded: { status, json } (a refusal's `{error}` included), or { cls } for a transport
 * failure (timeout, redirect, network, oversize, bad_reply). No redirect is followed.
 */
export async function boundedPost(fetch, url, body, headers, { ms = REQUEST_MS, max = REPLY_MAX } = {}) {
  const ac = new AbortController();
  let timer;
  // (a non-200 status that arrived before the deadline is that status even if its body then stalls: never a timeout)
  // (the clock decides, not the timer's turn: a status first seen at or past the deadline is a timeout, as boundedGet)
  let arrived = null;
  const t0 = performance.now();
  const deadline = new Promise((resolve) => { timer = setTimeout(() => { ac.abort(); resolve(arrived !== null && arrived !== 200 ? { status: arrived, json: null } : { cls: "timeout" }); }, ms); });
  const exchange = (async () => {
    const res = await fetch(url, { method: "POST", body, redirect: "error", signal: ac.signal, headers: { "content-type": "application/json", ...headers } });
    const late = () => performance.now() - t0 >= ms;
    if (late()) return { cls: "timeout" };
    arrived = res.status;
    if (res.redirected || (res.status >= 300 && res.status < 400)) return { cls: "redirect" };
    // (a non-200 status that arrived in time is that status; its body (a refusal's reason) counts only if it too is
    //  complete before the deadline, else the status alone: a late reason never drops the attempt, and nothing retries)
    if (res.status !== 200) {
      let json = null;
      try { const b = await readCapped(res, max); if (!late()) json = JSON.parse(Buffer.from(b).toString("utf8")); } catch { /* (the status alone) */ }
      return { status: res.status, json };
    }
    // (a 200 must carry a JSON body complete before the deadline: no body, or one that isn't JSON, is a bad reply; one
    //  completing past the deadline is a timeout, as boundedGet)
    if (!res.body) return { cls: "bad_reply" };
    const bytes = await readCapped(res, max);
    if (late()) return { cls: "timeout" };
    let json;
    try { json = JSON.parse(Buffer.from(bytes).toString("utf8")); } catch { return { cls: "bad_reply" }; }
    return { status: res.status, json };
  })().catch((e) => ({ cls: e?.cls === "oversize" ? "oversize" : ac.signal.aborted ? "timeout" : isRedirect(e) ? "redirect" : "network" }));
  try { return await Promise.race([exchange, deadline]); } finally { clearTimeout(timer); }
}

/** fetch's refusal of a redirect (redirect: "error"): Node throws "fetch failed" with the reason as its cause, as
 * chain-sync.mjs. Without this a refused redirect would read as a network failure, which the poll retries. */
const isRedirect = (e) => /redirect/i.test(String(e?.message ?? "")) || /redirect/i.test(String(e?.cause?.message ?? ""));

/** The service as `host pair` uses it, over fetch: pair, result, and the paged chain read. */
export function realService({ fetch = globalThis.fetch } = {}) {
  return {
    pair: (origin, body, header) => boundedPost(fetch, `${origin}${PAIR_ROUTE}`, body, { "sagebrush-sig": header }),
    result: (origin, body, header) => boundedPost(fetch, `${origin}${RESULT_ROUTE}`, body, { "sagebrush-sig": header }),
    chainPage: async (origin, target, header) => {
      const r = await boundedGet(fetch, `${origin}${target}`, { "sagebrush-sig": header }, { max: CHAIN_PAGE_BYTES, ms: REQUEST_MS, refusalMax: REFUSAL_MAX });
      return r.bytes ? { bytes: r.bytes } : Number.isSafeInteger(r.status) ? { status: r.status, json: r.json } : { cls: r.cls };
    },
  };
}

/** The command's wait: ms, or until `signal` aborts; its abort listener removed once the wait ends either way, so a
 * long poll leaves none behind. */
export const abortableSleep = (signal) => (ms) => new Promise((r) => {
  const done = () => { clearTimeout(t); signal?.removeEventListener("abort", done); r(); };
  const t = setTimeout(done, ms);
  signal?.addEventListener("abort", done, { once: true });
});

/** A service refusal's registered code, or a transport class, as the command's own refusal. */
const failed = (r) => {
  if (r?.cls) refuse("outcome_unknown", `host pair: the service couldn't be reached (${r.cls})`);
  // (a server error is a fault whatever its body says: only a 4xx answer carries a refusal of this request)
  if (!(r?.status >= 400 && r?.status < 500)) refuse("outcome_unknown", `host pair: the service failed (${r?.status})`);
  // (a refusal passes as itself only with the status the registry gives it: a host-local code (no status, e.g.
  //  pairing_expired) or a code under another status (a 400 not_found) is outcome_unknown, the attempt kept)
  const code = r?.json?.error;
  refuse(typeof code === "string" && REASON_STATUS.get(code) === r.status ? code : "outcome_unknown", "host pair: the service refused");
};
/** A registered reason (schema/fleet/reasons.json) as itself; anything else, from the service or not, outcome_unknown. */
const registered = (code) => (typeof code === "string" && REASON_STATUS.has(code) ? code : "outcome_unknown");
const isCode = (s) => typeof s === "string" && /^[a-z2-7]{8}$/.test(s);
/** A code's expiry: a positive safe integer of ms, within EXPIRY_SLACK_MS of this host's clock `t`. */
const isExpiry = (e, t) => Number.isSafeInteger(e) && e > 0 && Math.abs(e - t) <= EXPIRY_SLACK_MS;
const ASK = "The fleet fingerprint shown in the Sagebrush app (xxxx-xxxx-xxxx-xxxx-xxxx): ";
/** Is an attempt or an identity visible before the lock (a look only)? Anything but "absent" counts as visible. */
function visibleAttempt(paths, fsx) {
  for (const f of [PAIRING, "pin", "host-cert"]) {
    try { fsx.lstatSync(join(paths.identity, f)); return true; } catch (e) { if (e?.code !== "ENOENT") return true; }
  }
  return false;
}

/**
 * The --no-tty terminal: the words go to stderr, a live code goes to stdout as one JSON line ({v: 1, pairing: {code,
 * host_fingerprint, expires_ms}}), and nothing is ever asked (--fleet is required).
 */
function noTty(stdout = (s) => process.stdout.write(s), stderr = (s) => process.stderr.write(s)) {
  return {
    write: (s) => stderr(s),
    ask: async () => refuse("bad_form", "host pair: --no-tty asks nothing"),
    code: (o) => stdout(`${JSON.stringify({ v: 1, pairing: o })}\n`),
    close() {},
  };
}

function parseArgs(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i += 2) {
    const k = argv[i], v = argv[i + 1];
    // (--no-tty takes no value: a machine runs the command, e.g. a pod's PID-1 agent; --fleet is then required)
    if (k === "--no-tty") { if (Object.hasOwn(o, k)) return null; o[k] = true; i -= 1; continue; }
    if (!["--fleet", "--service", "--name"].includes(k) || typeof v !== "string" || Object.hasOwn(o, k)) return null;
    o[k] = v;
  }
  return o;
}

/**
 * The command. `argv`: after "pair". `deps` (all seams for tests): uid(), rootUid, paths, tty ({write, ask, close} or
 * null), lock (takeOwnership's), classify(paths), machineId, brokerUid, service (realService's shape), now() (wall
 * ms), newHostId(), nonce(), sleep(ms), signal, write (pairWrite's; given `owned`), startHint (the command the person runs next), chainBudget ({ entries, bytes }), io, fsx. Resolves { code, line } (code 2: usage).
 */
export async function pairCommand(argv, deps = {}) {
  const args = parseArgs(argv);
  if (args === null) return { code: 2, line: null, usage: USAGE };
  if (args["--no-tty"] && args["--fleet"] === undefined) return { code: 2, line: null, usage: `${USAGE}\n(--no-tty needs --fleet: there is no one to ask)` };
  const { uid = () => process.getuid?.() ?? -1, rootUid = 0, paths = hostPaths(), service = realService(), now = Date.now,
    newHostId = newId, nonce = () => randomBytes(16).toString("base64url"), signal = commandSignal(), io = realIo, fsx = fs,
    sleep = abortableSleep(signal),
    write = pairWrite, startHint = "systemctl start sagebrush-supervisor.service", chainBudget: budget = { entries: CHAIN_ENTRIES_MAX, bytes: CHAIN_BYTES_MAX } } = deps;
  if (uid() !== rootUid) return { code: 1, line: { v: 1, refused: "not_granted" } };
  const tty = args["--no-tty"] ? noTty(deps.stdout, deps.stderr) : Object.hasOwn(deps, "tty") ? deps.tty : (await import("./backup-init.mjs")).realTty();
  let lock = null;
  try {
    if (!tty) refuse("not_granted", "host pair: no controlling terminal to show the code on");
    const stopped = () => { if (signal?.aborted) refuse("outcome_unknown", "host pair: stopped by a signal; run it again to resume"); };
    if (args["--service"] !== undefined && !AUDIENCES.includes(args["--service"])) refuse("bad_form", "host pair: not a known service");
    // (the service this run means: the given one; with --no-tty, else the default, in every comparison below, so a
    //  machine's run never answers paired for, or resumes, an attempt with another service; interactively an attempt's
    //  own service is resumed when none is given, as before)
    const meant = args["--service"] ?? (args["--no-tty"] ? AUDIENCES[0] : undefined);
    // The service's rule: 1 to 32 of [a-z0-9-]. The default is the machine's hostname, folded into it.
    const name = args["--name"] ?? (hostname().toLowerCase().replace(/[^a-z0-9-]/g, "-").slice(0, 32) || "host");
    if (!NAME.test(name)) refuse("bad_form", "host pair: a name is 1 to 32 of a-z, 0-9 and -");
    // Every argument is checked before any filesystem effect (the lock file's creation included).
    const given = args["--fleet"] === undefined ? undefined : normalizeFleetFp(args["--fleet"]);
    if (args["--fleet"] !== undefined && given === null) refuse("bad_form", "host pair: not a fleet fingerprint");
    // A prompted fingerprint is an argument too: when no attempt or identity is visible (a read-only look: nothing is
    // created), it is asked and checked BEFORE the lock, whose file a first run would create. The lock still decides:
    // an intent found under it after all is the attempt, and the answer must be its anchor.
    let asked;
    if (given === undefined && !visibleAttempt(paths, fsx)) {
      asked = normalizeFleetFp(await tty.ask(ASK));
      stopped();
      if (!asked) refuse("bad_form", "host pair: no fleet fingerprint given");
    }
    const anchor = given ?? asked;
    // The ownership lock, no wait: the daemon holds it while it runs.
    try { lock = await (deps.lock ?? takeOwnership)(paths, { rootUid }); } catch (e) { if (e?.busy || e?.code === "in_progress") refuse("in_progress", "host pair: the daemon owns this host; stop it first"); throw e; }
    // The supervisor's own classify inputs (host-main realDeps): the machine-id file's exact text and the broker
    // account's uid, which firstBoot made the keys' owner. Any other value misreads a normal host as BROKEN or CLONE.
    const classifyReal = (p) => {
      const broker = (deps.brokerAccount ?? brokerAccount)();
      if (!broker || !Number.isSafeInteger(broker.uid) || broker.uid <= 0) refuse("not_granted", "host pair: no broker account on this host");
      return classify(p, { machineId: deps.machineId ?? readMachineId, brokerUid: broker.uid, rootUid });
    };
    // The lock is re-checked before every authoritative write: a lost lock (its holder gone) means another owner may
    // run, so nothing more is written and the intent stays for the rerun.
    const owned = () => { if (typeof lock?.held !== "function" || !lock.held()) refuse("outcome_unknown", "host pair: the ownership lock was lost; run it again"); };
    // Every request goes through `call` (d3r8): the signal and the lock are checked right before it is sent and again
    // once its reply is in (an await), so nothing is sent, and no reply acted on, by a run that lost the host.
    const call = async (send) => { stopped(); owned(); const r = await send(); stopped(); owned(); return r; };
    // A malformed or foreign intent is never guessed at: refused, with what to do said on the terminal.
    const intentAt = (d) => {
      try { return readIntent(d, { uid: rootUid, fsx }); } catch (e) {
        tty.write("pairing.json isn't an attempt this command can resume. Run `sagebrush-agent host reset-identity`, then pair again.\n");
        throw e;
      }
    };
    const st = await (deps.classify ?? classifyReal)(paths);
    if (st.state === "PAIRED") {
      // A crash after the identity's commit leaves the attempt's intent behind: an intent naming the host id the
      // certificate names IS that attempt, completed; it's removed and the run reports paired. Any other is already paired.
      const left = exists(paths.identity, fsx) ? intentAt(paths.identity) : null;
      // (--no-tty, run at every start of a machine whose identity may already be paired: with no attempt left, paired is
      //  the answer when the pinned fleet's genesis is the given anchor and the service the pin's; else refused as before)
      if (left === null && args["--no-tty"]) {
        // (the service this run would pair with: the given one, else the default, so a DEV-paired host never answers
        //  paired to a run that expects the default service)
        if (meant !== st.pin?.aud) refuse("not_granted", "host pair: this host is paired with another service");
        const genesis = readRegular(join(paths.identity, "chain", "0"), CHAIN_ENTRY_MAX, "chain/0", fsx);
        if (await fleetFp(st.pin.fleet, new Uint8Array(genesis)) !== anchor) refuse("not_granted", "host pair: this host is paired with another fleet");
        owned(); // (still this host's owner after those reads: a lost lock reports nothing as paired)
        return { code: 0, line: { v: 1, paired: true } };
      }
      if (left === null || st.cert?.body?.host !== left.host || st.pin?.aud !== left.origin) refuse("in_progress", "host pair: this host is already paired");
      // (d3r8) Success is reported only for the attempt this run names: the given or typed anchor and service must be
      // the intent's, and the pinned fleet's genesis must be that anchor; else not_granted, the intent kept.
      if ((anchor !== undefined && anchor !== left.fleet_fp) || (meant !== undefined && meant !== left.origin)) {
        refuse("not_granted", "host pair: a different fleet fingerprint or service than the attempt's");
      }
      const genesis = readRegular(join(paths.identity, "chain", "0"), CHAIN_ENTRY_MAX, "chain/0", fsx);
      if (await fleetFp(st.pin.fleet, new Uint8Array(genesis)) !== left.fleet_fp) refuse("not_granted", "host pair: the pinned fleet isn't the attempt's");
      removeIntent(paths.identity, left, { owned, uid: rootUid, io, fsx });
      tty.write(`Paired (an earlier run finished the pairing). Start the host: ${startHint}\n`);
      return { code: 0, line: { v: 1, paired: true } };
    }
    if (st.state !== "FRESH" && st.state !== "PAIRING") refuse("not_granted", `host pair: the identity is ${st.state}`);
    const keys = st.keys;
    const dir = paths.identity;
    const drop = (exp) => removeIntent(dir, exp, { owned, uid: rootUid, io, fsx });

    // The intent: resumed (its values are the attempt), or a new one, durable before any request. A missing identity
    // directory is made only for a new intent, once its anchor is checked: a refusal before that creates nothing.
    let x = identityDir(dir, rootUid, fsx) ? intentAt(dir) : null;
    if (x !== null) {
      const t = now();
      if (t > x.created_ms + RESUME_HORIZON_MS || t < x.created_ms) { drop(x); refuse("pairing_expired", "host pair: the attempt is past its resume horizon; run it again"); }
      if (b64(await hostFingerprint(x.host, keys.sign.raw, keys.enc.raw)) !== x.host_fp) { drop(x); refuse("pairing_expired", "host pair: the host's keys changed since the attempt began; run it again"); }
      if ((anchor !== undefined && anchor !== x.fleet_fp) || (meant !== undefined && meant !== x.origin)) {
        refuse("not_granted", "host pair: a different fleet fingerprint or service than the attempt's");
      }
    } else {
      let fp = anchor;
      if (fp === undefined) fp = normalizeFleetFp(await tty.ask(ASK)); // (an identity seen before the lock, no intent under it)
      stopped();
      if (!fp) refuse("bad_form", "host pair: no fleet fingerprint given");
      const host = newHostId();
      x = { v: 1, host, host_fp: b64(await hostFingerprint(host, keys.sign.raw, keys.enc.raw)), origin: args["--service"] ?? AUDIENCES[0], fleet_fp: fp, created_ms: now() };
      owned();
      identityDir(dir, rootUid, fsx, { create: true, io });
      owned();
      writeIntent(dir, x, { io, fsx });
    }
    // The intent and every directory entry that reaches it are durable before any request: the identity directory and
    // its parent fsynced again, on a resume too (the run that wrote the intent may have failed its directory's fsync).
    owned();
    syncDir(dir, io, fsx);
    syncDir(dirname(dir), io, fsx);
    const sig = (method, target, body) => signRequest({ aud: x.origin, method, target, body, host: x.host, key: keys.sign, fields: { gen: 1, ts: now(), nonce: nonce() } });
    const showHost = async () => tty.write(`This host's fingerprint: ${showFingerprint(await hostFingerprint(x.host, keys.sign.raw, keys.enc.raw))}\n`);

    // The request, on a first attempt AND on every resume: the service's re-POST is idempotent per host id and keys
    // (the same pairing, a fresh code, the old code dead). So a resume shows a code the person can use even when the
    // earlier attempt was interrupted after the pairing id was saved but before its code was shown.
    {
      stopped();
      if (Object.hasOwn(x, "pairing")) tty.write("\nResuming the pairing started earlier.\n");
      const body = enc(JSON.stringify({ host: x.host, sign_key: b64(keys.sign.raw), enc_key: b64(keys.enc.raw), fingerprint: x.host_fp, name }));
      const r = await call(() => service.pair(x.origin, body, sig("POST", PAIR_ROUTE, body)));
      if (r?.status !== 200) failed(r);
      // The whole reply is checked before anything of it is saved: a live code, approved, or expired, and nothing else.
      const j = r.json;
      const live = exactKeys(j, ["pairing", "code", "expires_at_ms"]) && isCode(j.code) && isExpiry(j.expires_at_ms, now());
      const ended = exactKeys(j, ["pairing", "state"]) && (j.state === "approved" || j.state === "expired");
      if (!isId(j?.pairing) || !(live || ended)) refuse("outcome_unknown", "host pair: the service's reply isn't a pairing");
      if (Object.hasOwn(x, "pairing") && j.pairing !== x.pairing) refuse("outcome_unknown", "host pair: the service answered with another pairing than the attempt's");
      if (j.state === "expired") { drop(x); refuse("pairing_expired", "host pair: the pairing expired; run it again"); }
      if (!Object.hasOwn(x, "pairing")) { owned(); x = addPairing(dir, x, j.pairing, { uid: rootUid, io, fsx }); }
      if (live) {
        tty.write(`\nPairing code: ${j.code.slice(0, 4)}-${j.code.slice(4)}  (enter it in the Sagebrush app within 10 minutes)\n`);
        await showHost();
        // (--no-tty: the code as one JSON line on stdout, now, for the machine running the command to relay)
        tty.code?.({ code: `${j.code.slice(0, 4)}-${j.code.slice(4)}`, host_fingerprint: showFingerprint(await hostFingerprint(x.host, keys.sign.raw, keys.enc.raw)), expires_ms: j.expires_at_ms });
      }
    }

    // The poll, every POLL_MS, until approved, expired, not_found, a signal, or a refusal.
    let approved = null;
    for (;;) {
      stopped();
      // (bounded locally too: never past the attempt's resume horizon, whatever the service keeps answering; the intent
      // stays, and the rerun finds it past the horizon)
      const t = now();
      if (t > x.created_ms + RESUME_HORIZON_MS || t < x.created_ms) refuse("outcome_unknown", "host pair: the attempt is past its resume horizon; run it again");
      const body = enc(JSON.stringify({ pairing: x.pairing }));
      const r = await call(() => service.result(x.origin, body, sig("POST", RESULT_ROUTE, body)));
      if (r?.status === 200) {
        const j = r.json;
        if (j?.state === "approved" && exactKeys(j, ["state", "fleet", "cert"]) && isId(j.fleet) && typeof j.cert === "string") { approved = j; break; }
        if (j?.state === "expired" && exactKeys(j, ["state"])) { drop(x); refuse("pairing_expired", "host pair: the pairing expired; run it again"); }
        if (!(j?.state === "pending" && exactKeys(j, ["state"]))) refuse("outcome_unknown", "host pair: the service's poll reply isn't a state");
      } else if (r?.status === 404 && r?.json?.error === "not_found") { // (only the registered 404: another status is a fault, the intent kept)
        drop(x);
        refuse("not_found", "host pair: the service doesn't know this pairing; run it again");
      } else if (!(r?.cls === "timeout" || r?.cls === "network") && !(r?.status === 429 && r?.json?.error === "rate")) failed(r); // (only a timeout, a network failure or the registered 429 rate polls again; a 200 that isn't JSON, or is over its cap, is a fault)
      // (a rate refusal's retry_after_s is waited out, as the chain read does, at most POLL_WAIT_MAX_MS: the horizon check
      //  above still ends the poll)
      const ra = r?.status === 429 ? r?.json?.retry_after_s : undefined;
      await sleep(Number.isSafeInteger(ra) && ra >= 0 ? Math.min(Math.max(ra * 1000, POLL_MS), POLL_WAIT_MAX_MS) : POLL_MS);
    }

    // The chain, from genesis to the head the service has now, the anchor checked BEFORE anything is written.
    stopped();
    // Bounded as a whole: the genesis is checked against the anchor on the first page, before more is read; the
    // service's head, the entries and the pages' bytes are each held to their budget.
    // A rate refusal, or a transport failure, reads the same page again once the wait allows (the refusal's
    // retry_after_s, else POLL_MS), inside CHAIN_DEADLINE_MS from the first page and while no signal came. The service's
    // head never goes back between pages, and the pin is at least the highest head seen.
    const entries = [];
    let after = -1, head = null, bytes = 0, top = -1;
    const t0 = now();
    const late = () => { const t = now(); if (t < t0 || t - t0 > CHAIN_DEADLINE_MS) refuse("outcome_unknown", "host pair: the chain couldn't be read in time; run it again"); };
    for (;;) {
      stopped();
      late(); // (and before each request: a wait that overslept the deadline sends nothing)
      const target = chainTarget(after < 0 ? null : after);
      const r = await call(() => service.chainPage(x.origin, target, sig("GET", target, new Uint8Array(0))));
      late(); // (each page as it arrives: one past the deadline is never used)
      if (!r?.bytes) {
        const rate = r?.status === 429 && r?.json?.error === "rate";
        if (!rate && r?.cls !== "timeout" && r?.cls !== "network") refuse("outcome_unknown", "host pair: the chain couldn't be read");
        const s = r?.json?.retry_after_s;
        const wait = rate && Number.isSafeInteger(s) && s >= 0 ? Math.max(s, 1) * 1000 : POLL_MS;
        const t = now();
        if (t < t0 || t + wait > t0 + CHAIN_DEADLINE_MS) refuse("outcome_unknown", "host pair: the chain couldn't be read in time; run it again");
        await sleep(wait);
        continue;
      }
      bytes += r.bytes.length;
      if (bytes > budget.bytes) refuse("limit", "host pair: the chain is over its byte budget");
      const p = parseChainPage(r.bytes, after);
      if (after < 0) {
        if (p.entries.length === 0) refuse("bad_form", "host pair: an empty chain");
        if (await fleetFp(approved.fleet, p.entries[0]) !== x.fleet_fp) refuse("not_granted", "host pair: the fleet's fingerprint isn't the one given; nothing was written");
      }
      if (!Number.isSafeInteger(p.head) || p.head + 1 > budget.entries || entries.length + p.entries.length > budget.entries) refuse("limit", "host pair: the chain has too many entries");
      if (p.head < top) refuse("outcome_unknown", "host pair: the service's chain head went back between pages; run it again");
      top = p.head;
      entries.push(...p.entries);
      after = p.next;
      head = p.head;
      if (p.entries.length === 0 || after >= head) break;
    }
    // A pin already saved (PAIRING: an earlier run's write, interrupted) never moves back: the chain must replay through it.
    const state = await replayChain(entries, { aud: x.origin, fleet: approved.fleet }, st.state === "PAIRING" ? st.pin : null);
    if (state.seq < top) refuse("outcome_unknown", "host pair: the chain read stopped below a head the service named; run it again");
    const pin = { fleet: approved.fleet, aud: x.origin, seq: state.seq, hash: state.head };
    let certBytes;
    try { certBytes = unb64(approved.cert); } catch { refuse("bad_form", "host pair: the certificate isn't base64url"); }
    const cert = await verifyCertFor(certBytes, keys, pin, state).catch(() => refuse("not_granted", "host pair: the certificate isn't this host's in this fleet"));
    if (cert?.body?.host !== x.host) refuse("not_granted", "host pair: the certificate names another host id");
    stopped();
    late(); // (and again before the commit: the replay and the certificate's check are awaits too)
    owned();
    // (pairWrite checks the lock again after each of its awaits and before each of its writes)
    await write(paths, { keys, entries, pin, certBytes }, { owned, rootUid, io, fsx });
    owned(); // (lost during the write: the intent stays, and the rerun reconciles it against what was written)
    drop(x);
    tty.write(`Paired. Start the host: ${startHint}\n`);
    return { code: 0, line: { v: 1, paired: true } };
  } catch (e) {
    // The code only (no path, key, code or message reaches the line).
    // (and only a registered one: every refusal, the service's included, passes this one gate)
    return { code: 1, line: { v: 1, refused: e instanceof FleetError ? registered(e.code) : "outcome_unknown" } };
  } finally {
    try { await lock?.release?.(); } catch { /* (released with the process) */ }
    tty?.close?.();
  }
}
