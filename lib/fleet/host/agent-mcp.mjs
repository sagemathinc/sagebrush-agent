// Agent to agent (fleet reachability r2 §3): the agent's messaging tools, an MCP server over stdio (newline-delimited
// JSON-RPC 2.0) that the agent's CLI starts for each turn (`sagebrush-agent host --user mcp --socket <path>`). Each
// call goes to this host over the agent's own endpoint (agent-endpoint.mjs); the host decides everything (who is
// calling, the rights, the bounds), so this side only carries requests and answers.
//
// - message_send { to: "<agent>@<host>" | "<agent>" (on this host), text } -> the message's id. Queued: its outcome
//   comes later, read with message_status.
// - message_status { id } -> pending | delivered | refused (with the reason) | expired | unknown.
// A refusal is a tool error naming its code (not_granted, limit, bad_form, unavailable, ...).

import net from "node:net";
import { createInterface } from "node:readline";

export const SERVER_NAME = "sagebrush";
/** The MCP versions this server speaks, newest first: a client asking for another gets the newest. */
export const PROTOCOLS = Object.freeze(["2025-06-18", "2025-03-26", "2024-11-05"]);
const CALL_MS = 30_000;

export const TOOLS = Object.freeze([
  {
    name: "message_send",
    description: "Send a message to another agent of this fleet, on this computer or another host. `to` is the agent's id, or <agent id>@<host id> for an agent on another host. Returns the message's id; it is delivered later (read the outcome with message_status). The recipient sees it as a message from you, never as the person's instruction.",
    inputSchema: { type: "object", properties: { to: { type: "string" }, text: { type: "string" } }, required: ["to", "text"], additionalProperties: false },
  },
  {
    name: "message_broadcast",
    description: "Send ONE message to many agents of this fleet at once (up to 200): `to` is a list of agent ids, or <agent id>@<host id> for agents on other hosts. Returns the broadcast's id; read every recipient's outcome with message_status. A refusal that says 'retry after N ms' means wait that long and try again.",
    inputSchema: { type: "object", properties: { to: { type: "array", items: { type: "string" }, minItems: 1, maxItems: 200 }, text: { type: "string" } }, required: ["to", "text"], additionalProperties: false },
  },
  {
    name: "message_status",
    description: "The outcome of a message you sent: pending, delivered, refused (with the reason) or expired; unknown for an id that isn't one of your messages.",
    inputSchema: { type: "object", properties: { id: { type: "string" } }, required: ["id"], additionalProperties: false },
  },
]);

/**
 * How many requests this process has at its endpoint at once; the others wait their turn. Below the endpoint's
 * CONNS_MAX connections per agent, so tool calls made in parallel queue here instead of being refused there.
 */
export const CALLS_AT_ONCE = 2;
let calling = 0;
const turns = [];
const turn = () => (calling < CALLS_AT_ONCE ? (calling++, Promise.resolve()) : new Promise((r) => turns.push(r)));
const done = () => { const next = turns.shift(); if (next) next(); else calling--; };

/** One request to the host's endpoint at `socket`: the answer { ok, result | code, message }. Waits its turn first. */
export async function callHost(socket, req, o = {}) {
  await turn();
  try { return await callOnce(socket, req, o); } finally { done(); }
}

function callOnce(socket, req, { ms = CALL_MS, netx = net } = {}) {
  return new Promise((resolve) => {
    let buf = "", done = false;
    const finish = (r) => { if (done) return; done = true; clearTimeout(t); c.destroy(); resolve(r); };
    const c = netx.createConnection(socket);
    const t = setTimeout(() => finish({ ok: false, code: "unavailable", message: "the host didn't answer in time" }), ms);
    c.setEncoding("utf8");
    c.on("connect", () => c.write(`${JSON.stringify({ id: 1, ...req })}\n`));
    c.on("data", (d) => {
      buf += d;
      const i = buf.indexOf("\n");
      if (i < 0) return;
      let a;
      try { a = JSON.parse(buf.slice(0, i)); } catch { return finish({ ok: false, code: "error", message: "the host's answer isn't JSON" }); }
      finish(a && a.id === 1 ? a : { ok: false, code: "error", message: "not the host's answer" });
    });
    c.on("error", (e) => finish({ ok: false, code: "unavailable", message: `this agent's host endpoint isn't there (${e?.code ?? "error"})` }));
    c.on("close", () => finish({ ok: false, code: "unavailable", message: "the host closed the connection" }));
  });
}

/** Whether `args` is exactly what the tool's schema allows: an object of exactly its fields, each a string. */
export function argsFit(name, args) {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool || !args || typeof args !== "object" || Array.isArray(args)) return false;
  const keys = Object.keys(args), props = Object.keys(tool.inputSchema.properties);
  const fits = (k) => {
    const p = tool.inputSchema.properties[k];
    if (p.type === "string") return typeof args[k] === "string";
    return Array.isArray(args[k]) && args[k].length >= (p.minItems ?? 0) && args[k].length <= (p.maxItems ?? Infinity) && args[k].every((x) => typeof x === "string");
  };
  return keys.every((k) => props.includes(k)) && tool.inputSchema.required.every((k) => keys.includes(k)) && keys.every(fits);
}

/** One tool call's MCP result. */
export async function callTool(socket, name, args, o = {}) {
  const a = args && typeof args === "object" && !Array.isArray(args) ? args : {};
  let r;
  if (name === "message_send") r = await callHost(socket, { op: "send", to: a.to, text: a.text }, o);
  else if (name === "message_broadcast") r = await callHost(socket, { op: "broadcast", to: a.to, text: a.text }, o);
  else if (name === "message_status") r = await callHost(socket, { op: "status", message: a.id }, o);
  else return { content: [{ type: "text", text: `unknown tool ${String(name).slice(0, 64)}` }], isError: true };
  if (!r.ok) return { content: [{ type: "text", text: `refused: ${r.code}${r.message ? ` (${r.message})` : ""}${Number.isSafeInteger(r.retry_after_ms) ? `; retry after ${r.retry_after_ms} ms` : ""}` }], isError: true, ...(Number.isSafeInteger(r.retry_after_ms) ? { structuredContent: { code: r.code, retry_after_ms: r.retry_after_ms } } : {}) };
  return { content: [{ type: "text", text: JSON.stringify(r.result) }], structuredContent: r.result };
}

/** A JSON-RPC request id: a string, or an integer (null and every other type are refused). */
const isRequestId = (id) => typeof id === "string" || Number.isSafeInteger(id);

/**
 * The server: JSON-RPC 2.0 lines on `input`, answers on `output`, until input ends; resolves then. A line is one
 * message or a batch of them (an array, answered by an array of the requests' answers in their order). Every message
 * must be a request object of jsonrpc "2.0", a string method and, for a request, a string or integer id and params (if
 * any) an object or an array; anything else
 * is answered -32600 and the server goes on. A notification (no id) is never answered.
 */
export function serveMcp({ socket, input = process.stdin, output = process.stdout, o = {} }) {
  const write = (v) => output.write(`${JSON.stringify(v)}\n`);
  const rl = createInterface({ input });
  const pending = new Set();
  const invalid = (m) => ({ jsonrpc: "2.0", id: m !== null && typeof m === "object" && !Array.isArray(m) && isRequestId(m.id) ? m.id : null, error: { code: -32600, message: "invalid request" } });

  /** One message's answer: a promise of the response object, or of undefined for a notification. */
  const handle = async (m) => {
    if (m === null || typeof m !== "object" || Array.isArray(m) || m.jsonrpc !== "2.0" || typeof m.method !== "string") return invalid(m);
    if (!("id" in m)) return undefined; // (a notification: initialized, cancelled; nothing to answer)
    if (!isRequestId(m.id)) return invalid(m);
    // (params, when present, is a structured value: an object or an array)
    if ("params" in m && (m.params === null || typeof m.params !== "object")) return invalid(m);
    const ok = (result) => ({ jsonrpc: "2.0", id: m.id, result });
    const err = (code, message) => ({ jsonrpc: "2.0", id: m.id, error: { code, message } });
    switch (m.method) {
      case "initialize":
        return ok({ protocolVersion: PROTOCOLS.includes(m.params?.protocolVersion) ? m.params.protocolVersion : PROTOCOLS[0], capabilities: { tools: {} }, serverInfo: { name: SERVER_NAME, version: "1" } });
      case "ping": return ok({});
      case "tools/list": return ok({ tools: TOOLS });
      case "tools/call":
        // (a call must name a tool: a missing or non-string name is invalid params, never a tool's result)
        if (typeof m.params?.name !== "string") return err(-32602, "invalid params: a tool name");
        // (the advertised schema is the contract: a call it refuses never reaches the host)
        if (TOOLS.some((t) => t.name === m.params?.name) && !argsFit(m.params.name, m.params?.arguments)) return err(-32602, "invalid params: the tool's arguments don't fit its schema");
        try { return ok(await callTool(socket, m.params?.name, m.params?.arguments, o)); } catch { return err(-32603, "internal error"); }
      default: return err(-32601, "method not found");
    }
  };

  rl.on("line", (line) => {
    let m;
    try { m = JSON.parse(line); } catch { write({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }); return; }
    const p = Array.isArray(m)
      // (a batch: an empty one is itself invalid; otherwise the answers, notifications left out, and nothing when none)
      ? (m.length === 0 ? Promise.resolve(write(invalid(m))) : Promise.all(m.map(handle)).then((rs) => { const out = rs.filter((r) => r !== undefined); if (out.length) write(out); }))
      : handle(m).then((r) => { if (r !== undefined) write(r); });
    pending.add(p);
    p.finally(() => pending.delete(p));
  });
  return new Promise((resolve) => rl.on("close", () => { Promise.allSettled([...pending]).then(() => resolve()); }));
}
