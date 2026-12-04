// The browser channel's handshake, host side (design agent-autonomous-browser-channel.md r4 §3; O11 §7.2): the
// responder's checks on message 1, in the design's order, then ONE atomic durable compare-and-set per agent on the
// host's store, before message 2 can be written.
//
//   1. the relay-claimed host and aud are this host's own (a misrouted stream is refused before any Noise);
//   2. the key the broker holds is its current certificate's enc_key, exactly;
//   3. Noise reads message 1 (es, s, ss, the payload), in the suite the open names (chachapoly, the default, or
//      aesgcm; device-binding-and-browser-channel-d1.md §3 B1), as the relay's suite notice tells the host
//      (handshakeIntake): unauthenticated, it only picks the responder, and a lie fails message 1 since the protocol
//      name enters h;
//   4. the payload is the signed sb.browser-session.v1 record, verified through the core against the pinned chain: a
//      device signer counting at chain_seq and at the pinned head, or a bound signer through its binding in that chain
//      (device-binding-and-browser-channel-d1.md §2: live, its root device not removed, its channel-sign key, the
//      record's window inside the binding's), rerun on every fresh open and every resume; the record's suite
//      (chachapoly when absent) is the one used; its fields equal the prologue's; s equals its app_session_pub; its
//      time window holds; its mode and scope (core sessionScope): agent present iff scope agent, scope host only with
//      mode streams. A host-scope record is the person's own host-level streams (kernel, terminal, files), which belong
//      to the person and never to an agent grant (the remote-engine design): it names no agent, the stream's agent field
//      carries HOST_SCOPE_KEY ("@host") in its place. Host scope is admitted only while the host's CURRENT signed grant
//      says host_engine: true (absent means false); the host's own config may only narrow that (allowHostScope false).
//      Both are read again inside the commit. When a new grant turns host_engine off, the host closes at least the
//      kernel and terminal streams of every host-scope session, and the hub closes the whole host-scope session (4001);
//   5. the live checks (the caller's: the certificate not revoked, host_gen current and the grant giving this agent the
//      browser, i.e. the record's agent's grant_agent entry in the current grant listing "browser" in its broker
//      rights, the host and agent not revoked, horizon_s; for a host-scope record no grant is consulted: its signer is
//      an enrolled device of the fleet, or a bound key whose root device is, which (4) proved);
//   6. the compare-and-set (H1, H2; r4.1): a fresh session (resume_n 0) needs a browser_gen strictly above the agent's
//      highest, per slot (core sessionSlot): an agent's drive session under its id, its streams session under
//      `<agent>#streams`, so a chat stream never replaces the agent's browser-drive session, and a host-scope session
//      under HOST_SCOPE_KEY, "@host". An agent id ($defs/id, lowercase base32) never contains "#" or "@", so no two
//      share an entry. Its identity is the full authenticated tuple (host, agent, browser_gen, session): a
//      session id may recur under a higher browser_gen, never at an equal or lower one, so nothing needs a history of
//      retired ids.
//      A resume needs the agent's live session, its browser_gen, app key and record hash, and resume_n = stored + 1.
//      It rechecks (5) inside the commit, replaces the live session, and is durable (fsync) before it returns. Only
//      then can message 2 be written. A lost message 2 never rolls it back.
//   7. the one answer to a refusal (addendum A2): when the stored live session IS this record (the same session,
//      browser_gen, app key and record hash) and resume_n isn't stored + 1, a fresh open of it included, the commit
//      writes nothing and message 2 says so, authenticated: { refused: "resume_n", host_gen, browser_gen, resume_n:
//      <stored> }. It decides this path INSTEAD of (6)'s fresh-generation and stored + 1 rules, admits nothing, and
//      hands out no transport. Every other refusal stays silent. So an app whose message 2 was lost retries the SAME
//      resume_n, and moves to the next only on this answer naming exactly the value it tried.

import { b64, canonText, enc, isId, refuse, sha256b64 } from "../index.mjs";
import { HOST_SCOPE_KEY, STREAMS_SLOT_SUFFIX, openBrowserSession } from "../core/verify.mjs";
import { parseSuiteNotice } from "../core/relay.mjs";
import { DurableState, exactKeys } from "../host/store.mjs";
import { responder } from "./noise.mjs";
import { prologueBytes } from "./prologue.mjs";

export const RECORD_MAX = 65439;
// (RESUME_REFUSED lives in message2.mjs, its reader, so that a browser's client can read message 2 without this module)
import { RESUME_REFUSED } from "./message2.mjs";
export { RESUME_REFUSED };
export const STORE_NAME = "browser-channels.json";
const TWELVE_HOURS = 12 * 3600_000;
// (the prologue moved to prologue.mjs, unchanged, so a browser's client builds the same bytes without this module)
export { prologueBytes };

// ---- the store: one durable file per host, under the host's lock

const count = (v) => Number.isSafeInteger(v) && v >= 0;
const LIVE_KEYS = ["session", "browser_gen", "app_static", "record_sha256", "resume_n"];
/** A store slot's form: an agent id (drive), `<agent>#streams`, or "@host"; returns whether its sessions are streams. */
function slotForm(slot) {
  if (isId(slot)) return false;
  if (slot === HOST_SCOPE_KEY || (slot.endsWith(STREAMS_SLOT_SUFFIX) && isId(slot.slice(0, -STREAMS_SLOT_SUFFIX.length)))) return true;
  refuse("bad_form", "a channel store entry");
}
const B64_32 = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
function checkStore(st) {
  if (!exactKeys(st, ["v", "agents"]) || st.v !== 1 || !st.agents || typeof st.agents !== "object" || Array.isArray(st.agents)) refuse("bad_form", "the channel store's shape");
  for (const [agent, a] of Object.entries(st.agents)) {
    const streams = slotForm(agent);
    if (!exactKeys(a, ["high", "live"]) || !count(a.high)) refuse("bad_form", "a channel store entry");
    // (a live session's mode is kept only when it's streams, exactly in a streams slot: a drive entry is as it always was)
    if (a.live !== null && (!(streams ? exactKeys(a.live, [...LIVE_KEYS, "mode"]) && a.live.mode === "streams" : exactKeys(a.live, LIVE_KEYS)) || !isId(a.live.session)
      || !count(a.live.browser_gen) || a.live.browser_gen > a.high || !count(a.live.resume_n) || !B64_32.test(a.live.app_static) || !B64_32.test(a.live.record_sha256))) refuse("bad_form", "a channel store's live session");
  }
}

/** The host's channel store, a DurableState under the lock the host store owner holds (lib/fleet/host/store.mjs). */
export const openChannelStore = (dir, lock, io) => DurableState.attach(dir, STORE_NAME, { check: checkStore, initial: () => ({ v: 1, agents: {} }), lock, io });

/**
 * Retire an agent's channel slots (its revocation, deprovision or transfer away): both `<agent>` (drive) and
 * `<agent>#streams` leave the store, durably, in one commit. Its live sessions are the caller's to close. A later
 * session needs a fresh admission (every check above, and message 1 proves the record's own app session key, which
 * only its browser holds); after a removal or transfer the record's host_gen names a grant generation the host has
 * moved past. Returns the slots removed.
 */
export function retireSlots(store, agent) {
  if (!isId(agent)) refuse("bad_form", "retire: an agent id");
  const slots = [agent, agent + STREAMS_SLOT_SUFFIX];
  let removed = [];
  store.commit((st) => {
    removed = slots.filter((k) => Object.hasOwn(st.agents, k));
    for (const k of removed) delete st.agents[k];
  });
  return removed;
}

// ---- message 1

/**
 * The host's stream of a candidate pair, up to message 1: the relay's suite notice (a text message, at most one, first;
 * core/relay.mjs suiteNotice), then message 1 (bytes). Returns push(message): null after the notice, then
 * { suite, message1 } on message 1, where suite is acceptMessage1's ctx.suite: the notice's, or chachapoly without one.
 * The suite comes from the relay's notice and nothing else; anything out of this order is bad_form.
 */
export function handshakeIntake() {
  let suite = null, done = false;
  return (message) => {
    if (done) refuse("bad_form", "past message 1");
    if (typeof message === "string") {
      if (suite !== null) refuse("bad_form", "a second suite notice");
      suite = parseSuiteNotice(message);
      return null;
    }
    if (!(message instanceof Uint8Array)) refuse("bad_form", "message 1 isn't bytes");
    done = true;
    return { suite: suite ?? "chachapoly", message1: message };
  };
}

/**
 * Check message 1 and commit its acceptance. ctx:
 *   self: { host, aud, fleet }; prologue: the fields of the relay's admitted host open (§5.2), built by this host;
 *   encKey: { raw, dh } (the X25519 key it holds); cert: its own verified certificate (verifyHostCert: { encRaw, ... });
 *   chain: the pinned chain state; store: openChannelStore(...); now: ms;
 *   suite: the Noise suite the open names, "chachapoly" (the default) or "aesgcm";
 *   live(record, { mode, scope, key }): throws the refusal if a live check fails (it runs again inside the commit);
 *     among them, for scope "agent", that the current grant's entry for record.agent has "browser" in its broker
 *     rights; for scope "host", no grant check (the record names no agent);
 *   currentGrant(): the host's current verified grant body, or null: a host-scope record is admitted only while it
 *     says host_engine: true (absent means false, so without it every host-scope record is refused, not_granted);
 *   allowHostScope: a local off-switch that can only narrow: false refuses every host-scope record (not_granted), and
 *     true never admits one the grant doesn't;
 *   ephemeral: the fixtures only.
 * Returns { record, mode, scope, accepted: { host_gen, browser_gen, resume_n }, reply() } (mode: "drive" or "streams",
 * the one session machine to build; scope: "agent" or "host") where reply() writes message 2 (once) and returns
 * { message, send, receive }. Or, for (7) only, { record, mode, scope, refused: { host_gen, browser_gen,
 * resume_n: <stored> }, reply() } where reply() returns { message } alone: no transport, and nothing was committed. Every other refusal is a
 * FleetError, and nothing is committed.
 */
export async function acceptMessage1(message1, ctx) {
  const { R, payload, env } = await checkMessage1(message1, ctx);
  return acceptChecked(message1, ctx, { R, payload, env });
}

/**
 * The local part of acceptMessage1, (1) to (4): the prologue, the held key, Noise, the record and its fields against
 * the pinned chain. No live check, no store, nothing written, nothing over the network. Throws the refusal. The
 * listener runs it first, so junk message 1 is refused (and frees its place) before any freshness re-read (SEC P1).
 */
export async function precheckMessage1(message1, ctx) {
  // (nothing from the cached live state: the grant's host_engine is read fresh after the re-read, as on main)
  await checkMessage1(message1, ctx, { live: false });
}

async function checkMessage1(message1, ctx, { live = true } = {}) {
  const p = ctx.prologue;
  const pro = prologueBytes(p);
  // (1) a stream the relay routed here must be this host's own
  if (p.host !== ctx.self.host || p.fleet !== ctx.self.fleet) refuse("not_granted", "a stream for another host");
  if (p.aud !== ctx.self.aud) refuse("bad_audience");
  // (2) the held key is the certified one, checked here and not left to the handshake
  if (b64(ctx.encKey.raw) !== b64(ctx.cert.encRaw)) refuse("not_granted", "the held X25519 key isn't the certified one");
  // (3) Noise
  const suite = ctx.suite ?? "chachapoly";
  const R = responder({ s: ctx.encKey, prologue: pro, suite, ephemeral: ctx.ephemeral ?? null });
  // (the record is at most 65,439 bytes: Noise refuses a message 1 over 65,535, which is the record plus 96 bytes)
  const { rs, payload } = R.readMessage1(message1);
  // (4) the record
  const env = await openBrowserSession(payload, suite, { aud: p.aud, fleet: p.fleet, chain: ctx.chain, now: ctx.now });
  const r = env.body, { mode, scope, key, slot } = env;
  if (scope === "host" && live) hostScopeLive(ctx);
  // (the stream's agent is the session's key: the record's agent, or "@host" for a record that names none)
  for (const k of ["fleet", "aud", "session", "host", "agent", "browser_gen", "host_gen"]) if ((k === "agent" ? key : r[k]) !== p[k]) refuse("bad_form", `the record's ${k} isn't the stream's`);
  if (r.app_session_pub !== b64(rs)) refuse("bad_signature", "the initiator's key isn't the record's app_session_pub");
  if (!(r.not_before_ms <= r.not_after_ms && r.not_after_ms <= r.at_ms + TWELVE_HOURS)) refuse("bad_form", "a session record's lifetime");
  if (ctx.now < r.not_before_ms || ctx.now >= r.not_after_ms) refuse("grant_expired", "outside the record's window");
  return { R, payload, env };
}

async function acceptChecked(message1, ctx, { R, payload, env }) {
  const p = ctx.prologue;
  const r = env.body, { mode, scope, key, slot } = env;
  // (5) the live checks
  const scoped = Object.freeze({ mode, scope, key });
  ctx.live(r, scoped);
  // (6) the compare-and-set, durable before message 2 exists
  const recordSha = await sha256b64(payload);
  let stored = null;
  try {
    ctx.store.commit((st) => {
      ctx.live(r, scoped); // (rechecked at commit time: nothing cached from before)
      if (scope === "host") hostScopeLive(ctx);
      const a = st.agents[slot] ?? { high: 0, live: null };
      // (7) the exact live record at another counter: read only, decided before (6)'s rules, and thrown so nothing is written
      const l0 = a.live;
      if (l0 && l0.session === r.session && l0.browser_gen === r.browser_gen && l0.app_static === r.app_session_pub
        && l0.record_sha256 === recordSha && p.resume_n !== l0.resume_n + 1) {
        stored = l0.resume_n;
        refuse("replay", "resume_n isn't the next");
      }
      admitInto(st, slot, mode, a, r, p, recordSha);
    });
  } catch (e) {
    if (stored === null) throw e;
    const refused = { host_gen: r.host_gen, browser_gen: r.browser_gen, resume_n: stored };
    let written = false;
    return Object.freeze({
      record: r,
      mode,
      scope,
      refused,
      reply: () => {
        if (written) refuse("bad_form", "message 2 is written once");
        written = true;
        return { message: R.writeMessage2(enc(canonText({ refused: RESUME_REFUSED, ...refused }))).message };
      },
    });
  }
  const accepted = { host_gen: r.host_gen, browser_gen: r.browser_gen, resume_n: p.resume_n };
  return Object.freeze({
    record: r,
    mode,
    scope,
    // (who signed it, as verified: the device, and the binding when a bound key signed; the listener's resume identity
    //  and its rechecks against later chains use these and the record's bytes)
    signer: Object.freeze({ device: env.device?.id ?? null, label: env.device?.name ?? null, binding: env.binding?.id ?? null }),
    recordBytes: payload,
    accepted,
    reply: () => R.writeMessage2(enc(canonText(accepted))),
  });
}

/**
 * Whether a grant body lets this host admit host-scope sessions: host_engine exactly true (absent or false: no), and
 * the local switch not off. The switch only narrows.
 */
export const hostScopeAllowed = (grant, allowHostScope = true) => grant !== null && typeof grant === "object" && grant.host_engine === true && allowHostScope !== false;
function hostScopeLive(ctx) {
  if (!hostScopeAllowed(ctx.currentGrant?.() ?? null, ctx.allowHostScope)) refuse("not_granted", "host-scope sessions aren't granted on this host");
}

/** (6), inside the commit: the compare-and-set's writes under the session's slot (sessionSlot), or its refusal. */
function admitInto(st, slot, mode, a, r, p, recordSha) {
  {
    if (p.resume_n === 0) {
      // (strictly above the agent's highest, so every (host, agent, browser_gen, session) is new, whatever the id)
      if (r.browser_gen <= a.high) refuse("browser_gen_stale", "a new session needs a browser_gen above the agent's highest");
      a.high = r.browser_gen;
      a.live = { session: r.session, browser_gen: r.browser_gen, app_static: r.app_session_pub, record_sha256: recordSha, resume_n: 0, ...(mode === "streams" ? { mode } : {}) };
    } else {
      const l = a.live;
      if (!l || l.session !== r.session || l.browser_gen !== r.browser_gen) refuse("browser_gen_stale", "not the agent's live session");
      // (a resume keeps the session's mode and scope: both by the slot, the mode again here, and both again by the
      // record hash below, so a drive session is never resumed into streams)
      if ((l.mode ?? "drive") !== mode) refuse("bad_form", "a resume in another mode than its session's");
      if (l.app_static !== r.app_session_pub || l.record_sha256 !== recordSha) refuse("bad_form", "a resume with another key or record");
      if (p.resume_n !== l.resume_n + 1) refuse("replay", "resume_n isn't the next");
      l.resume_n = p.resume_n;
    }
    st.agents[slot] = a;
  }
}
