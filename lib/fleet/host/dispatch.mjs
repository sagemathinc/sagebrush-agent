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
// - A repokey open (the repo key put, repo-key.mjs) needs the same live owner device in host scope, but NOT host_engine:
//   the key must be able to arrive before the engine is on. Never in agent scope.
// - While the start restores the home (ctx.restoring(), user mode's start-restore), the repokey put is the ONLY open:
//   every other type, in either scope, is refused ("restoring"), so nothing reads or writes a home being restored.
// - The audit records the owner (device), host, scope, type and the outcome (open/refuse/close), never contents.
// - What this does NOT restrict: an agent computing on its host. The person-only rule is about opening the PERSON's
//   host-scope kernel or terminal over the channel. An agent runs the engine (the sagebrush CLI or Python package, its
//   own notebooks and kernels as its own processes) inside its own workspace, under its permission tiers, to check its
//   answers; in user mode it runs with the host user's rights anyway. It just never attaches to the person's kernels or
//   terminals, and never opens a host-scope stream. Nor can an agent's local process be attached or rebound to a person
//   session as a shortcut around admission: the hub's only entry is the listener's handshake. An agent's results reach
//   the person through chat, artifacts or files. (Paired rows: test/fleet-host-dispatch.test.mjs.)

import { allowsStreams } from "../core/verify.mjs";

export const SCOPES = Object.freeze(["host", "agent"]);
/**
 * The stream types (agents-ui's streams.mjs registers the first five; repokey is the repo-key op's; a session holds at most 16 streams) and the
 * scopes that may open each. Closed: a type not here is refused.
 */
export const MATRIX = Object.freeze({
  chat: Object.freeze(["host", "agent"]),      // one per agent conversation, meta { agent }; agent scope: its own only
  fleet: Object.freeze(["host", "agent"]),     // the request/response stream: ops checked per request (OPS)
  files: Object.freeze(["host", "agent"]),     // agent scope: its own workspace only; host scope: a path root
  kernel: Object.freeze(["host"]),             // meta { lang?, session?, title? } (kernel-provider.mjs metaError); host code authority: host scope only, never an agent's
  terminal: Object.freeze(["host"]),          // meta {}; at most 4 per session (streams.mjs)
  repokey: Object.freeze(["host"]),           // one put, one reply (repo-key.mjs): the owner's device, host_engine NOT needed
  replies: Object.freeze(["host"]),           // one agent's replies.jsonl, read only (replies-provider.mjs), meta { agent, from? }: the person only
});
/** The types only the person opens: host scope and a live owner device, but neither host_engine nor the restore's exception. */
export const PERSON_TYPES = Object.freeze(["replies"]);
/** The types that need a live owner device but not host_engine (the repo key must arrive before the engine is on). */
export const OWNER_TYPES = Object.freeze(["repokey"]);
export const ENGINE_TYPES = Object.freeze(["kernel", "terminal"]);
const TYPE = /^[a-z]{1,16}$/;

/**
 * The fleet stream's ops (PROVISIONAL names until agents-ui's act/query table): op -> { scopes, own } where `own` means
 * an agent-scope request may name only its own agent. Closed: an op not here is refused. Re-checked on every request.
 */
export const OPS = Object.freeze({
  // host-wide: the person's management of the host and its agents
  "agents.list": { scopes: ["host"] }, "agents.start": { scopes: ["host"] }, "agents.stop": { scopes: ["host"] },
  "agents.pause": { scopes: ["host"] }, "agents.resume": { scopes: ["host"] }, "agents.restart": { scopes: ["host"] },
  "agents.archive": { scopes: ["host"] }, "agents.clone": { scopes: ["host"] }, "agents.settings": { scopes: ["host"] },
  "agents.permissions": { scopes: ["host"] }, "team.post": { scopes: ["host"] }, "pools.list": { scopes: ["host"] },
  "pools.renew": { scopes: ["host"] }, "pools.set": { scopes: ["host"] }, "host.status": { scopes: ["host"] }, "audit.query": { scopes: ["host"] },
  // about one agent: host scope for any of its agents, agent scope for its own only
  "questions.list": { scopes: ["host", "agent"], own: true }, "questions.answer": { scopes: ["host", "agent"], own: true },
  "records.list": { scopes: ["host", "agent"], own: true }, "records.resolve": { scopes: ["host", "agent"], own: true },
  "memory.read": { scopes: ["host", "agent"], own: true }, "memory.search": { scopes: ["host", "agent"], own: true },
  "sensors.list": { scopes: ["host", "agent"], own: true }, "usage.get": { scopes: ["host", "agent"], own: true },
});

/**
 * Decide one stream open. session: { mode, scope, record, agent?, suspended? } (the listener's: mode and scope from the
 * verified record); a session that isn't a signed streams session (core allowsStreams) opens nothing, and nothing opens
 * while the session is suspended (R3); meta: the open's meta ({ agent } for
 * chat and agent-scope files); ctx: { hostEngine() -> boolean (the current grant's host_engine), ownerLive() -> boolean
 * (the signer still an owner device or a live binding), restoring() -> boolean (the start restores the home) }. Returns
 * { ok: true } or { ok: false, reason } with reason one of: unknown-type, mode, suspended, scope, restoring, not-own,
 * no-agent, engine-off, not-owner. On ok, `agent` is the agent the stream is about
 * (chat, files), resolved by agentOf.
 */
export function decideOpen(type, session, ctx, meta = {}) {
  if (typeof type !== "string" || !TYPE.test(type) || !Object.hasOwn(MATRIX, type)) return { ok: false, reason: "unknown-type" };
  if (!allowsStreams({ mode: session?.mode, body: session?.record })) return { ok: false, reason: "mode" };
  if (session.suspended === true) return { ok: false, reason: "suspended" };
  if (!SCOPES.includes(session?.scope)) return { ok: false, reason: "scope" };
  if (!MATRIX[type].includes(session.scope)) return { ok: false, reason: "scope" };
  if (ctx?.restoring?.() === true && !OWNER_TYPES.includes(type)) return { ok: false, reason: "restoring" };
  if (ENGINE_TYPES.includes(type)) {
    if (session.scope !== "host") return { ok: false, reason: "scope" }; // (categorical, whatever the matrix says)
    if (ctx?.hostEngine?.() !== true) return { ok: false, reason: "engine-off" };
    if (ctx?.ownerLive?.() !== true) return { ok: false, reason: "not-owner" };
  }
  if (OWNER_TYPES.includes(type)) {
    if (session.scope !== "host") return { ok: false, reason: "scope" }; // (categorical, whatever the matrix says)
    if (ctx?.ownerLive?.() !== true) return { ok: false, reason: "not-owner" };
  }
  if (PERSON_TYPES.includes(type)) {
    if (session.scope !== "host") return { ok: false, reason: "scope" }; // (categorical, whatever the matrix says)
    if (ctx?.ownerLive?.() !== true) return { ok: false, reason: "not-owner" };
  }
  if (type === "chat" || type === "files" || type === "replies") {
    // (host-scope files may instead name a path root: no agent then)
    const a = agentOf(meta?.agent, session, ctx, { required: type !== "files" || session.scope === "agent" });
    if (!a.ok) return a;
    return { ok: true, agent: a.agent };
  }
  return { ok: true };
}

/**
 * The agent a per-agent stream or op is about (ruling Dec 1 2026). Agent scope: the record's agent; a named agent must
 * be the same one, and another is REFUSED (not-own; never silently ignored). Host scope: the request must name an
 * agent (when required) that exists on this host (ctx.agentExists), else no-agent.
 */
export function agentOf(named, session, ctx, { required = true } = {}) {
  if (session.scope === "agent") {
    if (named === undefined || named === null) return { ok: true, agent: session.agent };
    return named === session.agent ? { ok: true, agent: session.agent } : { ok: false, reason: "not-own" };
  }
  if (named === undefined || named === null) return required ? { ok: false, reason: "no-agent" } : { ok: true, agent: null };
  return typeof named === "string" && ctx?.agentExists?.(named) === true ? { ok: true, agent: named } : { ok: false, reason: "no-agent" };
}

/**
 * Decide one request on the fleet stream, every time (the scope from the signed record, never the request). req: { op,
 * args }; ctx: { agentExists(agent) }. Returns { ok: true, agent? } or { ok: false, reason }: unknown-op, scope,
 * not-own, no-agent.
 */
export function decideOp(req, session, ctx) {
  const op = req?.op;
  if (typeof op !== "string" || !Object.hasOwn(OPS, op)) return { ok: false, reason: "unknown-op" };
  const rule = OPS[op];
  if (!SCOPES.includes(session?.scope) || !rule.scopes.includes(session.scope)) return { ok: false, reason: "scope" };
  if (rule.own) {
    const a = agentOf(req.args?.agent, session, ctx);
    return a.ok ? { ok: true, agent: a.agent } : a;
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

/**
 * decideOpen and decideOp with their audit line, every outcome (an open, and EVERY refusal, not-own included). audit:
 * the audit stream's record(line). Returns the decision.
 */
export function openAudited(type, session, ctx, meta, { audit, device, host }) {
  const d = decideOpen(type, session, ctx, meta);
  audit(auditLine({ device, host, scope: session?.scope ?? null, type: typeof type === "string" ? type.slice(0, 16) : null, outcome: d.ok ? "open" : "refuse", reason: d.ok ? null : d.reason }));
  return d;
}
export function opAudited(req, session, ctx, { audit, device, host }) {
  const d = decideOp(req, session, ctx);
  audit(auditLine({ device, host, scope: session?.scope ?? null, type: `fleet:${typeof req?.op === "string" ? req.op.slice(0, 32) : "?"}`, outcome: d.ok ? "op" : "refuse", reason: d.ok ? null : d.reason }));
  return d;
}
