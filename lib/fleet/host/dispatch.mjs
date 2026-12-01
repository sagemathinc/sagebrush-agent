// The host's stream dispatch (fleet reachability M1; SEC conditions 1-4 and the pairing ruling, Dec 1 2026): ONE closed
// matrix of stream type x session scope decides what a browser session may open. The client's meta or type never
// selects authority: an unknown type, or a type the session's scope doesn't allow, is refused, and so is a kernel or
// terminal open in agent scope, categorically (an AUTONOMOUS agent can never open or own a kernel or terminal; a
// PAIRING agent acts only through the person's own page, which holds the host-scope stream, never through dispatch).
//
// - scope comes from the verified, signed sb.browser-session.v1 record (exactly "host" or "agent"; agent scope names
//   the agent, host scope names none), never from the open's meta.
// - Host scope also needs, at EVERY kernel or terminal open: the signer a currently enrolled, non-removed owner device
//   or a live binding rooted in one (the admission's own check, rerun), and the current grant's host_engine true
//   (absent = false). Turning host_engine off closes the host's open kernel and terminal streams (closeOnEngineOff).
// - The audit records the owner (device), host, scope, type and the outcome (open/refuse/close), never contents.
// - What this does NOT restrict: an agent computing on its host. The person-only rule is about opening the PERSON's
//   host-scope kernel or terminal over the channel. An agent runs the engine (the sagebrush CLI or Python package, its
//   own notebooks and kernels as its own processes) inside its own workspace, under its permission tiers, to check its
//   answers; in user mode it runs with the host user's rights anyway. It just never attaches to the person's kernels or
//   terminals, and never opens a host-scope stream. Nor can an agent's local process be attached or rebound to a person
//   session as a shortcut around admission: the hub's only entry is the listener's handshake. An agent's results reach
//   the person through chat, artifacts or files. (Paired rows: test/fleet-host-dispatch.test.mjs.)

export const SCOPES = Object.freeze(["host", "agent"]);
/** type -> the scopes that may open it. Closed: a type not here is refused. */
export const MATRIX = Object.freeze({
  // the agent's own surfaces: its session's agent only
  chat: Object.freeze(["agent"]),
  questions: Object.freeze(["agent"]),
  records: Object.freeze(["agent", "host"]),
  memory: Object.freeze(["agent"]),
  sensors: Object.freeze(["agent"]),
  files: Object.freeze(["agent", "host"]),
  // the host's views and the person's management of its agents
  agents: Object.freeze(["host"]),
  team: Object.freeze(["host"]),
  usage: Object.freeze(["agent", "host"]),
  pools: Object.freeze(["host"]),
  host: Object.freeze(["host"]),
  audit: Object.freeze(["host"]),
  // host code authority: the person's host scope only, never an agent's
  kernel: Object.freeze(["host"]),
  terminal: Object.freeze(["host"]),
});
export const ENGINE_TYPES = Object.freeze(["kernel", "terminal"]);
const TYPE = /^[a-z]{1,16}$/;

/**
 * Decide one stream open. session: { scope, agent? } (from the verified record); ctx: { hostEngine() -> boolean (the
 * current grant's host_engine), ownerLive() -> boolean (the signer still an owner device or a live binding) }.
 * Returns { ok: true } or { ok: false, reason } with reason one of: unknown-type, scope, engine-off, not-owner.
 */
export function decideOpen(type, session, ctx) {
  if (typeof type !== "string" || !TYPE.test(type) || !Object.hasOwn(MATRIX, type)) return { ok: false, reason: "unknown-type" };
  if (!SCOPES.includes(session?.scope)) return { ok: false, reason: "scope" };
  if (!MATRIX[type].includes(session.scope)) return { ok: false, reason: "scope" };
  if (ENGINE_TYPES.includes(type)) {
    if (session.scope !== "host") return { ok: false, reason: "scope" }; // (categorical, whatever the matrix says)
    if (ctx?.hostEngine?.() !== true) return { ok: false, reason: "engine-off" };
    if (ctx?.ownerLive?.() !== true) return { ok: false, reason: "not-owner" };
  }
  return { ok: true };
}

/** The audit line for one decision: metadata only (never the meta's contents or any stream data). */
export const auditLine = ({ device, host, scope, type, outcome, reason = null }) => ({ op: "stream", device, host, scope, type, outcome, ...(reason ? { reason } : {}) });

/**
 * Close every open kernel and terminal stream once the grant turns host_engine off (B4: a narrowing). streams: an
 * iterable of { type, close(reason) }. Returns how many were closed.
 */
export function closeOnEngineOff(streams, hostEngine) {
  if (hostEngine === true) return 0;
  let n = 0;
  for (const s of streams) if (ENGINE_TYPES.includes(s.type)) { s.close("engine-off"); n++; }
  return n;
}
