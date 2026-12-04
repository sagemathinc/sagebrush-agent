// The repo key on a user-mode host (plans/repo-key-op.md, draft 3 and its Dec 4 addendum; SEC DESIGN CLEAR with R1-R4,
// Q1-Q3, A1-A4, P1, P2): the student's device puts the backup repository's key to its own host over the `repokey`
// stream, and the host's save and restore take it from the hub.
//
// - keyStore: the one key this host holds, in memory only. repoKey() is the save's (a COPY, or null: the caller writes
//   it to its 0700 tmpfs dir and zeroes its copy), whenRepoKey() the restore's (settles once a key is held). A replaced
//   or dropped key is zeroed. Nothing here writes the key to any disk, argv or env.
// - bindingReader: the chain's live repo binding for this host's own (project, machine), one of
//   { repo_id, key_fp, seq } | "never" | "ended" | "stale". "never" is only ever a positive proof of absence at a
//   freshly re-read head; every error is "stale". The (project, machine) comes from the host's verified certificate's
//   placement, which host.json must equal; until certificates carry it, only a DEV-audience host may use host.json's.
// - repoKeyProvider: the stream. One request, one reply, then close. The checks run in order, each before the next, and
//   a failed one stores nothing; the opened key is zeroed on every path that doesn't keep it.

import { b64, enc, isId, unb64, utf8 } from "../bytes.mjs";
import { canonText } from "../core/canonical.mjs";
import { REPO_ID_PART, repoBinding, repoKeyFp } from "../core/chain.mjs";
import { REPO_ID } from "../core/repo-ids.mjs";
import { keyId, verifyStrict } from "../core/ed25519.mjs";
import { open as hpkeOpen } from "../core/hpke.mjs";

export const LABEL = Object.freeze({
  info: "sagebrush.repo-key.v1\n",
  aad: "sagebrush.repo-key.v1",
  put: "sagebrush.repo-key.put.v1\n",
});
export const SEALED_LEN = 81; // 0x01 ‖ enc (32) ‖ ct (32-byte key + 16-byte tag)
export const SEALED_V1 = 0x01;
export const WHY = Object.freeze(["not-bound", "wrong-host", "stale-chain", "bad-seal", "repo-mismatch", "busy", "bad-form", "bad-sig", "repo-open-failed", "repo-check-invalid"]);
export const LIMITS = Object.freeze({ perMinute: 6, failures: 3, backoffMs: 60_000, readMs: 10_000 });
const PUT_KEYS = ["v", "op", "fleet", "project", "machine", "repo_id", "key_fp", "host", "sealed", "sig"];
const FP = /^[A-Za-z0-9_-]{43}$/;
const MAX_PUT = 4096;
/** A copy in fresh memory: a Buffer's slice() is a view of the same bytes, so zeroing it would zero the original. */
const copyOf = (k) => new Uint8Array(k);
/** A project or machine id as the chain names it (an opaque id from the GPU control plane, not a fleet id). */
const isPart = (v) => typeof v === "string" && REPO_ID_PART.test(v);

/**
 * The key's published fingerprint, the pod plan's (SEC C2): chain.mjs repoKeyFp, SHA-256 over "sagebrush.fp.v1\nrepo-key\n"
 * ‖ fleet ‖ project ‖ machine ‖ key, the one definition the devices, verify.mjs and the chain use. Never a label of its own.
 */
export const keyFp = (fleet, project, machine, key) => repoKeyFp(fleet, project, machine, key);

/** The bytes a put's `sig` signs (SEC R2: its own label, and `sealed` covered). */
export const putMessage = ({ aud, fleet, project, machine, repo_id, key_fp, host, sealed }) =>
  enc(LABEL.put + canonText({ v: 1, op: "put", aud, fleet, project, machine, repo_id, key_fp, host, sealed }));

/** The seal's HPKE info, from the host's OWN view: never copied from the payload. */
export const sealInfo = (ctx) => enc(LABEL.info + canonText({ v: 1, ...ctx }));

/**
 * The held key. put(key, { repo_id, key_fp }) keeps `key` (owned from then on: zeroed when replaced or dropped);
 * held() -> { repo_id, key_fp } | null; repoKey() -> a copy of the key, or null; whenRepoKey() -> a promise of the same
 * copy, settled once a key is held; drop() zeroes it.
 */
export function keyStore() {
  let cur = null; // { key, repo_id, key_fp }
  let waiters = [];
  return {
    held: () => (cur ? { repo_id: cur.repo_id, key_fp: cur.key_fp } : null),
    put(key, { repo_id, key_fp }) {
      if (!(key instanceof Uint8Array) || key.length !== 32) throw new TypeError("keyStore.put: a 32-byte key");
      if (cur && cur.key !== key) cur.key.fill(0);
      cur = { key, repo_id, key_fp };
      const w = waiters;
      waiters = [];
      for (const r of w) r(copyOf(cur.key));
    },
    repoKey: () => (cur ? copyOf(cur.key) : null),
    whenRepoKey() { return cur ? Promise.resolve(copyOf(cur.key)) : new Promise((r) => waiters.push(r)); },
    drop() { if (cur) { cur.key.fill(0); cur = null; } },
  };
}

/**
 * The host's own (project, machine): the verified certificate's placement, which host.json must equal; with none, a
 * DEV-audience host's host.json alone, else null. o: { placement() -> { project, machine } | null, config: { project,
 * machine } (host.json's), dev: boolean, log }.
 */
export function ownPlacement(o) {
  let p = null;
  try { p = o.placement?.() ?? null; } catch { p = null; }
  const c = o.config ?? {};
  const ok = (x) => x && isPart(x.project) && isPart(x.machine);
  if (p !== null) {
    if (!ok(p)) { o.log?.({ repo_key: "placement_bad" }); return null; }
    if (c.project !== p.project || c.machine !== p.machine) { o.log?.({ repo_key: "placement_mismatch" }); return null; }
    return { project: p.project, machine: p.machine };
  }
  if (o.dev === true && ok(c)) return { project: c.project, machine: c.machine };
  return null;
}

/**
 * The chain's repo binding for this host (the addendum's reader). o: { freshness (admit() -> boolean: a re-read of its
 * own), chain() -> the replayed state, placement() -> { project, machine } | null (ownPlacement) }. Returns binding():
 * a promise of { repo_id, key_fp, seq } | "never" | "ended" | "stale". It never rejects.
 */
export function bindingReader(o) {
  return async function binding() {
    try {
      const own = o.placement();
      if (!own) return "stale";
      if ((await o.freshness.admit()) !== true) return "stale";
      const state = o.chain();
      if (!(state?.repos instanceof Map)) return "stale";
      // (SEC C1: through the chain's own accessor, never a key format of ours. null is "never" only from a state that
      //  has the bindings map at all; a record must have the shape the reader needs, else "stale". The chain in this tree
      //  has no ended bindings: seq_ended, when the addendum's record adds it, is null for a live one and a seq for an end)
      const r = repoBinding(state, own.project, own.machine);
      if (r === null) return "never";
      if (!r || typeof r !== "object" || typeof r.repo_id !== "string" || !REPO_ID.test(r.repo_id) || typeof r.key_fp !== "string" || !FP.test(r.key_fp) || !Number.isSafeInteger(r.seq)) return "stale";
      if (r.seq_ended === undefined || r.seq_ended === null) return Object.freeze({ repo_id: r.repo_id, key_fp: r.key_fp, seq: r.seq });
      return Number.isSafeInteger(r.seq_ended) ? "ended" : "stale";
    } catch {
      return "stale";
    }
  };
}

/**
 * R3: whether the chain's binding, read again (binding(): a bindingReader), still names a held key: the key's
 * fingerprint computed from its own bytes (never a stored one) and compared in full with the binding's. o: { binding,
 * placement() (ownPlacement), fleet }. Returns keyNamed(key): a promise of { binding } | "never" | "ended" | "stale" |
 * "other" (the binding names another key, or the key isn't one).
 */
export function keyNamedBy(o) {
  return async function keyNamed(key) {
    const b = await o.binding();
    if (typeof b !== "object" || b === null) return b === "never" || b === "ended" ? b : "stale";
    const own = o.placement();
    if (!own) return "stale";
    let fp;
    try { fp = await keyFp(o.fleet, own.project, own.machine, key); } catch { return "other"; }
    return fp === b.key_fp ? { binding: b } : "other";
  };
}

/** The first message on the stream, or null at its end or after ms. */
async function firstMessage(stream, ms) {
  const it = stream[Symbol.asyncIterator]();
  let t;
  try {
    const r = await Promise.race([it.next(), new Promise((res) => { t = setTimeout(() => res({ done: true }), ms); })]);
    return r.done ? null : r.value;
  } catch { return null; } finally { clearTimeout(t); }
}

/** A put's closed shape, or null. */
function parsePut(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length > MAX_PUT) return null;
  let m;
  try { m = JSON.parse(utf8(bytes)); } catch { return null; }
  if (!m || typeof m !== "object" || Array.isArray(m)) return null;
  const keys = Object.keys(m);
  if (keys.length !== PUT_KEYS.length || !PUT_KEYS.every((k) => Object.hasOwn(m, k))) return null;
  if (m.v !== 1 || m.op !== "put") return null;
  if (![m.fleet, m.host].every(isId) || ![m.project, m.machine].every(isPart)) return null;
  if (typeof m.repo_id !== "string" || !REPO_ID.test(m.repo_id) || typeof m.key_fp !== "string" || !FP.test(m.key_fp)) return null;
  if (typeof m.sealed !== "string" || typeof m.sig !== "string") return null;
  return m;
}

/**
 * The `repokey` stream (hub.providers.set("repokey", ...)). o: {
 *   self: { host, aud, fleet }, encKey (the host's x25519 pair), chain() -> the replayed state,
 *   placement() -> { project, machine } | null, binding() (bindingReader's), store (keyStore),
 *   checkRepo(key, { repo_id }) -> "ok" | "empty" | "mismatch" (a throw: e.code "repo_open_failed" or "invalid" has its
 *   own word; any other is a storage or network error, `busy`),
 *   now, log, readMs, open (tests: hpke.mjs open) }.
 * The signer is the session's verified device (a bound key's root device): the put's `sig` must verify under it.
 */
export function repoKeyProvider(o) {
  const now = o.now ?? Date.now;
  const readMs = o.readMs ?? LIMITS.readMs;
  let inFlight = false;
  const perDevice = new Map(); // device -> { at: [ms...], failures, lastFail }
  const reply = async (stream, body) => {
    try { await stream.send(enc(JSON.stringify({ v: 1, ...body }))); } catch { /* (the page went away) */ }
    try { stream.close?.("done"); } catch { /* (closed already) */ }
  };
  const book = (device) => {
    let d = perDevice.get(device);
    if (!d) { d = { at: [], failures: 0, lastFail: -Infinity }; perDevice.set(device, d); }
    return d;
  };

  return (session) => ({
    async run(stream) {
      const device = session.signer?.device ?? null;
      if (!isId(device)) { await reply(stream, { ok: false, why: "bad-sig" }); return; }
      const d = book(device);
      const t = now();
      d.at = d.at.filter((x) => t - x < 60_000);
      if (inFlight || d.at.length >= LIMITS.perMinute || (d.failures >= LIMITS.failures && t - d.lastFail < LIMITS.backoffMs)) {
        await reply(stream, { ok: false, why: "busy" });
        return;
      }
      inFlight = true;
      d.at.push(t);
      let key = null;
      let out;
      try {
        out = await check(await firstMessage(stream, readMs), device, (k) => { key = k; });
      } catch (e) {
        // (SEC N3: the code only, never a message: an engine's stderr can't carry the key's password into a log)
        o.log?.({ repo_key: "error", code: typeof e?.code === "string" ? e.code.slice(0, 40) : "unknown" });
        out = { ok: false, why: "busy" };
      } finally {
        // (SEC R3: whatever happened, a key that wasn't kept is zeroed)
        if (key && !(out?.ok === true && out.kept === true)) key.fill(0);
        inFlight = false;
      }
      if (out.ok) { d.failures = 0; await reply(stream, { ok: true, key_fp: out.key_fp }); }
      else { d.failures++; d.lastFail = now(); o.log?.({ repo_key: "refused", why: out.why }); await reply(stream, { ok: false, why: out.why }); }
    },
  });

  async function check(bytes, device, opened) {
    const no = (why) => ({ ok: false, why });
    // 1. the closed shape
    const m = parsePut(bytes);
    if (!m) return no("bad-form");
    // 2. the signature, by the session's device, live at the pinned head (A1: a device key, never a bound one)
    const liveSigner = () => { const d = o.chain()?.devices?.get?.(device); return !!d && d.removed === null; };
    const state = o.chain();
    const dev = state?.devices?.get?.(device);
    if (!dev || dev.removed !== null) return no("stale-chain");
    let sig;
    try { sig = unb64(m.sig, 64); } catch { return no("bad-sig"); }
    if (!(await verifyStrict(dev.raw, putMessage({ ...m, aud: o.self.aud }), sig))) return no("bad-sig");
    // 3. its own host, fleet, project and machine
    const own = o.placement();
    if (!own) return no("stale-chain");
    if (m.host !== o.self.host || m.fleet !== o.self.fleet || m.project !== own.project || m.machine !== own.machine) return no("wrong-host");
    // 4. the chain's live binding names this repo_id and key_fp
    const b = await o.binding();
    if (b === "stale") return no("stale-chain");
    // (the signer again, at the head that refresh read: a device removed meanwhile puts nothing)
    if (!liveSigner()) return no("stale-chain");
    if (typeof b !== "object" || b === null) return no("not-bound");
    if (b.repo_id !== m.repo_id || b.key_fp !== m.key_fp) return no("not-bound");
    // 5. the seal opens under the host's own view of the context
    let sealed;
    try { sealed = unb64(m.sealed); } catch { return no("bad-seal"); }
    if (sealed.length !== SEALED_LEN || sealed[0] !== SEALED_V1) return no("bad-seal");
    const info = sealInfo({
      aud: o.self.aud, fleet: o.self.fleet, project: own.project, machine: own.machine, repo_id: b.repo_id, key_fp: b.key_fp,
      host: { id: o.self.host, kem: await keyId("x25519", o.encKey.raw) }, sender: { id: device, key: dev.keyId },
    });
    let key;
    try { key = await (o.open ?? hpkeOpen)(o.encKey, sealed.subarray(1, 33), info, enc(LABEL.aad), sealed.subarray(33)); } catch { return no("bad-seal"); }
    opened(key);
    if (!(key instanceof Uint8Array) || key.length !== 32) return no("bad-seal");
    // 6. the opened key is the one the binding names
    let fp;
    try { fp = await keyFp(o.self.fleet, own.project, own.machine, key); } catch { return no("bad-seal"); }
    if (fp !== b.key_fp) return no("bad-seal");
    // (a repeat of the held key: idempotent, nothing re-checked against the repo)
    const held = o.store.held();
    if (held && held.key_fp === b.key_fp && held.repo_id === b.repo_id) return { ok: true, key_fp: b.key_fp, kept: false };
    // 7. the repository opens with it (an error while checking is busy; only a definite "no" is repo-mismatch)
    if (typeof o.checkRepo !== "function") return no("busy");
    const lent = copyOf(key);
    let r;
    // (SEC K2: checkRepo's bounded busy ends in e.code "repo_open_failed", a word of its own that never reads as busy;
    //  "invalid" (its input or the handoff dir) likewise. Any other throw is a storage or network error: busy)
    try { r = await o.checkRepo(lent, { repo_id: b.repo_id }); }
    catch (e) {
      if (e?.code === "repo_open_failed") return no("repo-open-failed");
      if (e?.code === "invalid") return no("repo-check-invalid");
      throw e;
    } finally { lent.fill(0); }
    if (r !== "ok" && r !== "empty") return no(r === "mismatch" ? "repo-mismatch" : "busy");
    // (the binding again: a re-key or an end while the repo was checked is never stored over)
    const again = await o.binding();
    if (typeof again !== "object" || again === null || again.repo_id !== b.repo_id || again.key_fp !== b.key_fp) return no(again === "stale" ? "stale-chain" : "not-bound");
    if (!liveSigner()) return no("stale-chain");
    o.store.put(key, { repo_id: b.repo_id, key_fp: b.key_fp });
    return { ok: true, key_fp: b.key_fp, kept: true };
  }
}
