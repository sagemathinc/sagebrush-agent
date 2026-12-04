// Agent to agent (fleet reachability r2 §3): an agent's own send, what its `message_send` and `message_status` tools do
// on this host. The caller is named by the host (which agent's endpoint the request came in on), never by the request.
//
// - send(agent, { to, text }): `to` is "<agent>@<host>", or "<agent>" for an agent on this host. Checked here, from
//   this host's grant as it is now, before anything is queued: the caller is in the grant, active, and holds the `messages` right (not_granted). The rest
//   (the recipient's right, a shared tag, the recipient active, the rate) is the receiving host's, which answers with
//   a receipt the outbox records; for an agent on this host the same checks run here, under this host's grant, and
//   end the same way (peer-messages.mjs local). Queued in the outbox (its own bounds and inbox rules), then the
//   sender is kicked.
// - status(agent, id): the outcome of one of the caller's OWN messages: pending, delivered, refused (with the
//   receiver's reason) or expired; unknown for an id that isn't one of its messages.

import { isId, refuse } from "../index.mjs";

/** An address "<agent>@<host>", or "<agent>" on host `self`: { agent, host }, or null. */
export function parseAddress(to, self) {
  if (typeof to !== "string" || to.length > 53) return null;
  const [agent, host = self, ...rest] = to.split("@");
  return rest.length === 0 && isId(agent) && isId(host) ? { agent, host } : null;
}

/**
 * o: { self (this host's id), outbox (Outbox), sender ({ kick }), grantEntry(agent) -> the agent's entry in this
 * host's grant now, or null, active(agent) -> boolean }. Returns { send(agent, req) -> { id }, status(agent, id) -> { status, reason? } }; a
 * refusal throws a FleetError with its code.
 */
export function agentSend(o) {
  return Object.freeze({
    send(agent, req) {
      if (!isId(agent)) refuse("bad_form", "the calling agent");
      if (!req || typeof req !== "object" || Array.isArray(req)) refuse("bad_form", "a send's fields");
      for (const k of Object.keys(req)) if (k !== "to" && k !== "text") refuse("bad_form", `an unknown field ${k}`);
      const to = parseAddress(req.to, o.self);
      if (!to) refuse("bad_form", "to: <agent>@<host>");
      const entry = o.grantEntry(agent);
      if (!entry || !entry.broker.includes("messages")) refuse("not_granted", "this agent hasn't the messages right");
      if (o.active(agent) !== true) refuse("not_granted", "this agent isn't active here");
      const m = o.outbox.enqueue({ from_agent: agent, to_host: to.host, to_agent: to.agent, text: req.text });
      try { o.sender.kick(to.host); } catch { /* (queued: the sender's next start carries it) */ }
      return { id: m.id };
    },
    status(agent, id) {
      if (!isId(agent)) refuse("bad_form", "the calling agent");
      const r = isId(id) ? o.outbox.outcome(id, agent) : null;
      return r ? { status: r.status, ...(r.reason ? { reason: r.reason } : {}) } : { status: "unknown" };
    },
  });
}
