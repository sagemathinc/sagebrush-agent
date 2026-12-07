// The host's candidates publisher (fleet reachability r2.2 §9 #2): this host's signed sb.host-candidates.v1 list,
// put to the fleet service so browsers and the fleet's other hosts know where to dial it (candidates.mjs). The browser
// section is host.json's `candidates` (each a wss way in: a tunnel or a URL); the sealed host section is empty for now.
//
// - PUT /api/fleet/v1/host/candidates (candidates-service.mjs handleCandidatesPut), signed with the certified host key
//   (request.mjs signRequest, the same as the grant reader's GET), the list's bytes as the body.
// - A list lives 24 hours (CANDIDATES_LIFE_MS): it is put again every REPUBLISH_MS, well inside that, and after a
//   failure every RETRY_MS doubling to RETRY_MAX_MS, so a reader never finds this host's list run out for long.
// - `rev` rises strictly per host: it is the larger of the last one put + 1 and the list's at_ms, kept in a 0600 file
//   in the state directory, so a restart never puts a lower rev (which the service would refuse as a replay). When the
//   service still answers stale (the file was lost and the service holds a rev above this clock), the host reads its
//   own held list once (GET, the same route peers read), takes that rev as the floor and puts again at once.
// - Nothing is published when host.json names no candidates: a host without a way in has nothing to tell.

import * as fs from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { CANDIDATES_LIFE_MS, checkBrowserCandidates, parseAddr, sealHostCandidates } from "../core/candidates.mjs";
import { CANDIDATES_ROUTE, candidatesTarget } from "../core/candidates-service.mjs";
import { signRequest } from "../request.mjs";

export const REPUBLISH_MS = 6 * 3600_000;
export const RETRY_MS = 60_000;
export const RETRY_MAX_MS = 30 * 60_000;
export const PUT_MS = 10_000;
export const REV_FILE = "candidates.rev";

/**
 * host.json's `candidates`: at most 16 browser ways in, each { kind: "tunnel" | "url", addr: "wss://…" } (parseAddr's
 * canonical form). Returns the frozen browser section, or throws.
 */
export function browserCandidatesOf(v) {
  if (!Array.isArray(v) || v.length > 16) throw new Error("candidates");
  const seen = new Set();
  const list = Object.freeze(v.map((c) => {
    if (c === null || typeof c !== "object" || Object.keys(c).sort().join(",") !== "addr,kind") throw new Error("candidates");
    if (c.kind !== "tunnel" && c.kind !== "url") throw new Error("candidates");
    if (typeof c.addr !== "string" || !c.addr.startsWith("wss://") || seen.has(c.addr)) throw new Error("candidates");
    parseAddr(c.addr);
    seen.add(c.addr);
    return Object.freeze({ audience: "browser", kind: c.kind, addr: c.addr, proto: "wss" });
  }));
  // (the signer's own section rules too, loopback and the other refused addresses among them: a value the list could
  //  never carry is refused here, at the config, not at every publish)
  checkBrowserCandidates(list);
  return list;
}

/** The last rev put (0 when none), from the state directory's rev file. */
export function readRev(s, fsx = fs) {
  try { const n = Number(fsx.readFileSync(join(s, REV_FILE), "utf8").trim()); return Number.isSafeInteger(n) && n > 0 ? n : 0; } catch { return 0; }
}

function writeRev(s, rev, fsx) {
  const tmp = join(s, `.${REV_FILE}.${randomBytes(4).toString("hex")}`);
  fsx.writeFileSync(tmp, `${rev}\n`, { mode: 0o600 });
  fsx.renameSync(tmp, join(s, REV_FILE));
}

/**
 * o: { aud, origin (https://host[:port], as the grant reader's), fleet, host, certHash (the host certificate's hash),
 * keys: { sign } (the certified host key), gen() (the host's current grant generation), browser (browserCandidatesOf's
 * result), s (state dir), fetch, now, nonce, fsx, setTimer, clearTimer, say }. Returns { publish(), start(), stop() }.
 * publish() puts one list and resolves { ok, rev } or { ok: false, code }.
 */
export function candidatesPublisher(o) {
  const fsx = o.fsx ?? fs, now = o.now ?? Date.now, fetchFn = o.fetch ?? globalThis.fetch;
  const nonce = o.nonce ?? (() => randomBytes(16).toString("base64url"));
  const setTimer = o.setTimer ?? setTimeout, clearTimer = o.clearTimer ?? clearTimeout;
  const u = new URL(o.origin);
  if (u.protocol !== "https:" || (u.pathname !== "/" && u.pathname !== "") || u.search || u.hash) throw new Error("candidates publisher: the origin must be https://host[:port]");
  let timer = null, stopped = false, retry = RETRY_MS, inFlight = null;

  /** The rev of this host's own list as the service holds it (GET ?host=<self>), or null. */
  async function heldRev() {
    const target = candidatesTarget(o.host);
    const sig = signRequest({ aud: o.aud, method: "GET", target, host: o.host, key: o.keys.sign, fields: { gen: Math.max(1, o.gen()), ts: now(), nonce: nonce() } });
    const ac = new AbortController();
    const t = setTimer(() => ac.abort(), PUT_MS);
    try {
      const r = await fetchFn(`${u.origin}${target}`, { method: "GET", headers: { "sagebrush-sig": sig }, signal: ac.signal });
      if (r.status !== 200) return null;
      const env = JSON.parse(new TextDecoder().decode(new Uint8Array(await r.arrayBuffer())));
      const rev = env?.body?.rev;
      return env?.type === "sb.host-candidates.v1" && env?.body?.host === o.host && Number.isSafeInteger(rev) && rev > 0 && rev < Number.MAX_SAFE_INTEGER - 1 ? rev : null;
    } catch { return null; } finally { clearTimer(t); }
  }

  async function publish() {
    const first = await putOnce();
    if (first.ok || (first.code !== "stale_generation" && first.code !== "replay")) return first;
    // (stale: the service holds a higher rev than this host remembers; learn it once, then put just above it)
    const held = await heldRev();
    if (held === null) return first;
    try { writeRev(o.s, Math.max(held, readRev(o.s, fsx)), fsx); } catch { return first; }
    return putOnce();
  }

  async function putOnce() {
    if (!o.browser?.length) return { ok: false, code: "no_candidates" };
    const at = now();
    const rev = Math.max(readRev(o.s, fsx) + 1, at);
    const header = { fleet: o.fleet, aud: o.aud, host: o.host, cert: o.certHash, rev, at_ms: at, not_after_ms: at + CANDIDATES_LIFE_MS };
    const signer = { kind: "host", id: o.host, alg: "ed25519", key: o.keys.sign.key };
    const body = await sealHostCandidates(header, [...o.browser], [], signer, o.keys.sign);
    const sig = signRequest({ aud: o.aud, method: "PUT", target: CANDIDATES_ROUTE, body, host: o.host, key: o.keys.sign, fields: { gen: Math.max(1, o.gen()), ts: now(), nonce: nonce() } });
    const ac = new AbortController();
    const t = setTimer(() => ac.abort(), PUT_MS);
    try {
      const r = await fetchFn(`${u.origin}${CANDIDATES_ROUTE}`, { method: "PUT", headers: { "sagebrush-sig": sig, "content-type": "application/octet-stream" }, body, signal: ac.signal });
      if (r.status === 200) {
        // (the rev is kept once the service has it: the next list's is above it whatever the clock does)
        try { writeRev(o.s, rev, fsx); } catch { /* the next at_ms is above it anyway */ }
        return { ok: true, rev };
      }
      let code = `status_${r.status}`;
      try { const v = await r.json(); if (typeof v?.error === "string" && /^[a-z][a-z0-9_]{0,39}$/.test(v.error)) code = v.error; } catch { /* a bare status */ }
      // (a replay or a stale rev: the service holds a higher one; jump past it on the next try)
      if (code === "replay" || code === "stale_generation") { try { writeRev(o.s, rev, fsx); } catch { /* best effort */ } }
      return { ok: false, code };
    } catch (e) {
      return { ok: false, code: e?.name === "AbortError" ? "timed_out" : "transport" };
    } finally { clearTimer(t); }
  }

  const schedule = (ms) => { if (!stopped) timer = setTimer(cycle, ms); };
  async function cycle() {
    timer = null;
    inFlight = publish().catch(() => ({ ok: false, code: "error" }));
    const r = await inFlight;
    inFlight = null;
    if (r.ok) { retry = RETRY_MS; schedule(REPUBLISH_MS); return; }
    if (r.code === "no_candidates") return;
    o.say?.({ warning: "candidates_publish_failed", code: r.code });
    schedule(retry);
    retry = Math.min(retry * 2, RETRY_MAX_MS);
  }
  return {
    publish,
    start() { if (!stopped && timer === null && o.browser?.length) schedule(0); },
    async stop() { stopped = true; if (timer) clearTimer(timer); timer = null; if (inFlight) await inFlight; },
  };
}
