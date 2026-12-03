// Agent to agent (fleet reachability r2 §3): an agent's own send, what its `message_send` and `message_status` tools do
// on this host. The caller is named by the host (which agent's endpoint the request came in on), never by the request.
//
// - send(agent, { to, text }): `to` is "<agent>@<host>", or "<agent>" for an agent on this host. Checked here, from
//   this host's grant as it is now, before anything is queued: the caller is in the grant, active, and holds the `messages` right (not_granted). The rest
//   (the recipient's right, a shared tag, the recipient active, the rate) is the receiving host's, which answers with
//   a receipt the outbox records; for an agent on this host the same checks run here, under this host's grant, and
//   end the same way (peer-messages.mjs local). Queued in the outbox (its own bounds and inbox rules; staged, its
//   file written with the other sends meanwhile), then the sender is kicked.
// - status(agent, id): the outcome of one of the caller's OWN messages: pending, delivered, refused (with the
//   receiver's reason) or expired; unknown for an id that isn't one of its messages.

import { FleetError, isId, refuse } from "../index.mjs";
import { BROADCAST_MAX } from "./outbox.mjs";

/** An agent's broadcasts, at most, per minute. */
export const BROADCASTS_PER_MIN = 10;

/** An address "<agent>@<host>", or "<agent>" on host `self`: { agent, host }, or null. */
export function parseAddress(to, self) {
  if (typeof to !== "string" || to.length > 53) return null;
  const [agent, host = self, ...rest] = to.split("@");
  return rest.length === 0 && isId(agent) && isId(host) ? { agent, host } : null;
}

/**
 * o: { self (this host's id), outbox (Outbox), sender ({ kick }), grantEntry(agent) -> the agent's entry in this
 * host's grant now, or null, active(agent) -> boolean }. Returns { send(agent, req) -> a promise of { id } (once the
 * message's file is durable), status(agent, id) -> { status, reason? } }; a refusal throws a FleetError with its code.
 */
export function agentSend(o) {
  const casts = new Map(); // agent -> when its broadcasts of the last minute were queued
  return Object.freeze({
    /**
     * broadcast(agent, { to: [address...], text }): ONE record to up to BROADCAST_MAX recipients, each "<agent>@<host>"
     * or "<agent>" (this host), each once. The caller's own right and activity as send(); at most BROADCASTS_PER_MIN a
     * minute per agent (a refusal says when to retry). Counted once against the sender's message rate. Returns { id,
     * recipients }; status(agent, id) then gives every recipient's outcome.
     */
    broadcast(agent, req) {
      if (!isId(agent)) refuse("bad_form", "the calling agent");
      if (!req || typeof req !== "object" || Array.isArray(req)) refuse("bad_form", "a broadcast's fields");
      for (const k of Object.keys(req)) if (k !== "to" && k !== "text") refuse("bad_form", `an unknown field ${k}`);
      if (!Array.isArray(req.to) || req.to.length === 0 || req.to.length > BROADCAST_MAX) refuse("bad_form", `to: 1..${BROADCAST_MAX} addresses`);
      const to = req.to.map((x) => parseAddress(x, o.self) ?? refuse("bad_form", "to: <agent>@<host> addresses"));
      const entry = o.grantEntry(agent);
      if (!entry || !entry.broker.includes("messages")) refuse("not_granted", "this agent hasn't the messages right");
      if (o.active(agent) !== true) refuse("not_granted", "this agent isn't active here");
      const t = (o.now ?? Date.now)(), mine = (casts.get(agent) ?? []).filter((x) => x > t - 60_000);
      if (mine.length >= BROADCASTS_PER_MIN) {
        const wait = mine[0] + 60_000 - t;
        throw Object.assign(new FleetError("rate", `at most ${BROADCASTS_PER_MIN} broadcasts a minute: retry after ${wait} ms`), { retry_after_ms: wait });
      }
      const b = o.outbox.enqueueBroadcast({ from_agent: agent, to, text: req.text });
      casts.set(agent, [...mine, t]);
      for (const h of new Set(to.map((x) => x.host))) { try { o.sender.kick(h); } catch { /* (queued: the sender's next start carries it) */ } }
      return { id: b.id, recipients: to.length };
    },
    send(agent, req) {
      if (!isId(agent)) refuse("bad_form", "the calling agent");
      if (!req || typeof req !== "object" || Array.isArray(req)) refuse("bad_form", "a send's fields");
      for (const k of Object.keys(req)) if (k !== "to" && k !== "text") refuse("bad_form", `an unknown field ${k}`);
      const to = parseAddress(req.to, o.self);
      if (!to) refuse("bad_form", "to: <agent>@<host>");
      const entry = o.grantEntry(agent);
      if (!entry || !entry.broker.includes("messages")) refuse("not_granted", "this agent hasn't the messages right");
      if (o.active(agent) !== true) refuse("not_granted", "this agent isn't active here");
      // (staged: its file written with the other sends meanwhile, its id answered once that file is durable)
      return o.outbox.stage({ from_agent: agent, to_host: to.host, to_agent: to.agent, text: req.text }).then((m) => {
        try { o.sender.kick(to.host); } catch { /* (queued: the sender's next start carries it) */ }
        return { id: m.id };
      });
    },
    status(agent, id) {
      if (!isId(agent)) refuse("bad_form", "the calling agent");
      const r = isId(id) ? o.outbox.outcome(id, agent) : null;
      return r ? { status: r.status, ...(r.reason ? { reason: r.reason } : {}), ...(r.recipients ? { recipients: r.recipients } : {}) } : { status: "unknown" };
    },
  });
}
