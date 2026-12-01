// Fleet reachability r2, the freshness rule: the Worker's freshness receipt
// sb.fleet-head.v1, and the host's freshness timer.
//
//   body = { fleet, aud, host, nonce, chain_seq, head_hash, grant_gen, grant_digest, issued_at_ms, expires_at_ms }
//
// Signed by a chain SERVICE key (serviceKeyAt: device-anchored, rotatable and revocable through the chain; never a key
// from config), over the domain-separated canonical bytes every fleet object uses. nonce is the 32 random bytes the
// host sent with its poll; grant_gen and grant_digest are that host's current grant (both null before its first).
//
// The honest limit: a receipt defeats replay by caches, CDNs and the network, and proves the poll was answered live. It
// does NOT prove the head is the latest: a malicious live Worker can sign a stale head indefinitely. The 5-minute
// deadline covers outages, replays and missing verified answers; against deliberate withholding the residual lasts
// until a direct device or peer push succeeds. The Worker is trusted for liveness, never for authenticity. Local-first
// trade-off: with the internet down for over 5 minutes, even LAN-only peers suspend until a verified poll or push.

import { refuse } from "./bytes.mjs";
import { serviceKeyAt } from "./chain.mjs";
import { open } from "./envelope.mjs";
import { bodyValidator } from "./schemas.mjs";

export const FLEET_HEAD_TYPE = "sb.fleet-head.v1";
export const RECEIPT_LIFE_MS = 60_000;
export const RECEIPT_SKEW_MS = 30_000;
export const RECEIPT_AGE_MS = 90_000;
/** Without a verified success for this long (monotonic), no new admissions and live channels suspend. */
export const FRESHNESS_DEADLINE_MS = 5 * 60_000;
/**
 * The typed control events that still pass while suspended, so the host wiring lets exactly these through and nothing
 * else: a receipt (equal, or ahead and then fetched and verified) and a pushed head verified as a fetch would be. They
 * never reach agents and never use the suspended authorization.
 */
export const FRESHNESS_CONTROL_EVENTS = Object.freeze(["poll-ok-equal", "poll-ok-ahead-verified", "push"]);

/**
 * Compare a pinned identity with another: "lower", "equal" or "higher", by seq (or gen). An equal seq with another hash
 * is a fork or a substitution: refused with `code`. A null gen (no grant yet) is below every gen.
 */
function order(knownN, knownH, n, h, code) {
  const a = knownN ?? -1, b = n ?? -1;
  if (b < a) return "lower";
  if (b > a) return "higher";
  if (h !== knownH) refuse(code, "the same height, another identity");
  return "equal";
}

/**
 * The host's check of a receipt. ctx: { aud, fleet, chain (the pinned chain state), host (this host's id), nonce (the
 * one it just sent), nonceSeen(nonce) -> bool, now (wall clock, ms), known: { chain_seq, head_hash, grant_gen,
 * grant_digest } (its persisted pins) }. In order: the form, fleet and audience; the type; the schema; the signer is the
 * chain service key in force at the receipt's seq (at the pinned head, for a seq past it: an ahead receipt only ever
 * asks for a fetch); this host; the nonce is the one sent, and unused; the clock rule: 0 < expires - issued <= 60 s,
 * issued <= now + 30 s, now <= expires + 30 s, now - issued <= 90 s; the pins: lower refused, equal only with the same
 * hash and digest. Returns { status: "equal" | "ahead", ahead: { chain, grant }, nonce, chain_seq, head_hash,
 * grant_gen, grant_digest }. "ahead" means fetch and verify before counting it a success; only "equal" is one by itself.
 */
export async function verifyFleetHead(bytes, ctx) {
  const env = await open(bytes, {
    aud: ctx.aud, fleet: ctx.fleet,
    resolveKey: (signer, t, body) => {
      if (t !== FLEET_HEAD_TYPE) refuse("bad_form", "another type");
      bodyValidator("fleet-head")(body);
      return serviceKeyAt(ctx.chain, signer, Math.min(body.chain_seq, ctx.chain.seq));
    },
  });
  const b = env.body;
  if (b.host !== ctx.host) refuse("not_granted", "a receipt for another host");
  if (b.nonce !== ctx.nonce) refuse("replay", "not the nonce this host just sent");
  if (ctx.nonceSeen(b.nonce)) refuse("replay", "this nonce was answered before");
  const life = b.expires_at_ms - b.issued_at_ms;
  if (!(life > 0 && life <= RECEIPT_LIFE_MS)) refuse("bad_form", "a receipt lives more than 0 and at most 60 s");
  if (b.issued_at_ms > ctx.now + RECEIPT_SKEW_MS || ctx.now > b.expires_at_ms + RECEIPT_SKEW_MS || ctx.now - b.issued_at_ms > RECEIPT_AGE_MS) refuse("clock_skew", "outside the receipt's window");
  if ((b.grant_gen === null) !== (b.grant_digest === null)) refuse("bad_form", "grant_gen and grant_digest are both null or both set");
  const k = ctx.known;
  const chain = order(k.chain_seq, k.head_hash, b.chain_seq, b.head_hash, "chain_fork");
  const grant = order(k.grant_gen, k.grant_digest, b.grant_gen, b.grant_digest, "stale_generation");
  if (chain === "lower") refuse("chain_fork", "a head below this host's pin");
  if (grant === "lower") refuse("stale_generation", "a grant below this host's pin");
  const ahead = { chain: chain === "higher", grant: grant === "higher" };
  return Object.freeze({ status: ahead.chain || ahead.grant ? "ahead" : "equal", ahead, nonce: b.nonce, chain_seq: b.chain_seq, head_hash: b.head_hash, grant_gen: b.grant_gen, grant_digest: b.grant_digest });
}

const pinsOf = (p) => Object.freeze({ chain_seq: p.chain_seq, head_hash: p.head_hash, grant_gen: p.grant_gen, grant_digest: p.grant_digest });

/**
 * Compare pins without refusing, per authority: -1 (lower), 0 (equal and identical), 1 (higher), or NaN (the same
 * height under another identity: a fork or a substitution). A null gen (no grant yet) is below every gen.
 */
function compare(known, p) {
  const one = (a, ah, b, bh) => { const x = a ?? -1, y = b ?? -1; return y < x ? -1 : y > x ? 1 : ah === bh ? 0 : NaN; };
  return { chain: one(known.chain_seq, known.head_hash, p.chain_seq, p.head_hash), grant: one(known.grant_gen, known.grant_digest, p.grant_gen, p.grant_digest) };
}
const equal = (c) => c.chain === 0 && c.grant === 0;
const notLower = (c) => c.chain >= 0 && c.grant >= 0; // (false for NaN)
const forward = (c) => notLower(c) && (c.chain > 0 || c.grant > 0);

/**
 * The state at boot, from the persisted pins: suspended (no admission, live channels paused) until the first verified
 * success. `last_ok` is the monotonic time of the last verified success, `pending` the nonce of the poll in flight.
 */
export const freshInit = (pins) => Object.freeze({ pins: pinsOf(pins), last_ok: null, pending: null });

/**
 * The host's freshness timer, pure: (state, event, mono) -> { admit, live: "run" | "suspend", state, fetch }. `mono` is
 * a MONOTONIC clock (ms), never the wall clock: the deadline is 5 minutes after the last verified success. Events:
 *   { kind: "poll-sent", nonce }            the host sent a poll with this nonce (the one its receipt must carry)
 *   { kind: "poll-ok-equal", receipt }      verifyFleetHead's result, status "equal", for the pending nonce: a success
 *   { kind: "poll-ok-ahead-verified", receipt, pins }  an "ahead" receipt for the pending nonce, after the returned
 *                                           chain and grant bytes verified and moved the pins to `pins`: a success
 *   { kind: "poll-invalid" }                an answer that didn't verify: nothing changes, the deadline keeps running
 *   { kind: "peer-claim", claim }           a peer's { chain_seq, head_hash, grant_gen, grant_digest }: never persisted;
 *                                           fetch is true when it is ahead of the pins, or the same height under
 *                                           another identity (fetch and verify, then push; a failed fetch changes nothing)
 *   { kind: "push", pins }                  pushed chain and grant objects that verified as a fetch would: higher pins
 *                                           move forward and count as a success; equal or older is ignored
 * A receipt whose nonce isn't the pending poll's (a replay, or one relayed by a peer) never resumes, and a nonce counts
 * once. A receipt event always carries verifyFleetHead's result; a push or fetch only pins that verified.
 */
export function freshness(state, event, mono) {
  let s = state, fetch = false, ok = false;
  const pendingReceipt = (r) => s.pending !== null && r && r.nonce === s.pending;
  switch (event?.kind) {
    case "poll-sent":
      s = { ...s, pending: event.nonce };
      break;
    case "poll-ok-equal":
      if (pendingReceipt(event.receipt) && event.receipt.status === "equal" && equal(compare(s.pins, event.receipt))) ok = true;
      break;
    case "poll-ok-ahead-verified":
      if (pendingReceipt(event.receipt) && event.receipt.status === "ahead" && forward(compare(s.pins, event.pins)) && notLower(compare(event.receipt, event.pins))) {
        s = { ...s, pins: pinsOf(event.pins) };
        ok = true;
      }
      break;
    case "poll-invalid":
      break;
    case "peer-claim":
      { const c = compare(s.pins, event.claim); fetch = !(c.chain <= 0 && c.grant <= 0); }
      break;
    case "push":
      if (forward(compare(s.pins, event.pins))) {
        s = { ...s, pins: pinsOf(event.pins) };
        ok = true;
      }
      break;
    default:
      refuse("bad_form", "an unknown freshness event");
  }
  if (ok) s = { ...s, last_ok: mono, pending: event.kind === "push" ? s.pending : null };
  const admit = s.last_ok !== null && mono >= s.last_ok && mono - s.last_ok < FRESHNESS_DEADLINE_MS;
  return { admit, live: admit ? "run" : "suspend", state: Object.freeze(s), fetch };
}
