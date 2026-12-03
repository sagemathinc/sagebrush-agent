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
    name: "message_status",
    description: "The outcome of a message you sent: pending, delivered, refused (with the reason) or expired; unknown for an id that isn't one of your messages.",
    inputSchema: { type: "object", properties: { id: { type: "string" } }, required: ["id"], additionalProperties: false },
  },
]);

/** One request to the host's endpoint at `socket`: the answer { ok, result | code, message }. */
export function callHost(socket, req, { ms = CALL_MS, netx = net } = {}) {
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
  return keys.every((k) => props.includes(k)) && tool.inputSchema.required.every((k) => keys.includes(k)) && keys.every((k) => typeof args[k] === "string");
}

/** One tool call's MCP result. */
export async function callTool(socket, name, args, o = {}) {
  const a = args && typeof args === "object" && !Array.isArray(args) ? args : {};
  let r;
  if (name === "message_send") r = await callHost(socket, { op: "send", to: a.to, text: a.text }, o);
  else if (name === "message_status") r = await callHost(socket, { op: "status", message: a.id }, o);
  else return { content: [{ type: "text", text: `unknown tool ${String(name).slice(0, 64)}` }], isError: true };
  if (!r.ok) return { content: [{ type: "text", text: `refused: ${r.code}${r.message ? ` (${r.message})` : ""}` }], isError: true };
  return { content: [{ type: "text", text: JSON.stringify(r.result) }], structuredContent: r.result };
}

/** The server: JSON-RPC lines on `input`, answers on `output`, until input ends. Resolves then. */
export function serveMcp({ socket, input = process.stdin, output = process.stdout, o = {} }) {
  const send = (msg) => output.write(`${JSON.stringify({ jsonrpc: "2.0", ...msg })}\n`);
  const rl = createInterface({ input });
  const pending = new Set();
  rl.on("line", (line) => {
    let m;
    try { m = JSON.parse(line); } catch { return send({ id: null, error: { code: -32700, message: "parse error" } }); }
    // (anything but a request object, a batch included, is an invalid request: answered, and the server goes on)
    if (m === null || typeof m !== "object" || Array.isArray(m) || typeof m.method !== "string") {
      const id = m !== null && typeof m === "object" && !Array.isArray(m) && (typeof m.id === "string" || Number.isSafeInteger(m.id)) ? m.id : null;
      return send({ id, error: { code: -32600, message: "invalid request" } });
    }
    const has = "id" in m && m.id !== null;
    if (!has) return; // (a notification: initialized, cancelled; nothing to answer)
    const ok = (result) => send({ id: m.id, result });
    switch (m.method) {
      case "initialize":
        return ok({ protocolVersion: PROTOCOLS.includes(m.params?.protocolVersion) ? m.params.protocolVersion : PROTOCOLS[0], capabilities: { tools: {} }, serverInfo: { name: SERVER_NAME, version: "1" } });
      case "ping": return ok({});
      case "tools/list": return ok({ tools: TOOLS });
      case "tools/call": {
        // (the advertised schema is the contract: a call it refuses never reaches the host)
        if (TOOLS.some((t) => t.name === m.params?.name) && !argsFit(m.params.name, m.params?.arguments)) return send({ id: m.id, error: { code: -32602, message: "invalid params: the tool's arguments don't fit its schema" } });
        const p = callTool(socket, m.params?.name, m.params?.arguments, o).then(ok, () => send({ id: m.id, error: { code: -32603, message: "internal error" } }));
        pending.add(p);
        p.finally(() => pending.delete(p));
        return undefined;
      }
      default: return send({ id: m.id, error: { code: -32601, message: "method not found" } });
    }
  });
  return new Promise((resolve) => rl.on("close", () => { Promise.allSettled([...pending]).then(() => resolve()); }));
}
