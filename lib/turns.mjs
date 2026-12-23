// Claude Agent SDK messages -> Sagebrush turn events (web/agents/events.ts).
import { SIGN_IN_TEXT, signInFailure } from "./claude-cli.mjs";
import { IMAGE_REJECTED_TEXT, imageRejected } from "./image.mjs";

// (a closed reason for a turn Claude Code ended over the person's sign-in or an image the API refused: our words for it,
//  never Claude Code's own text)
const CLOSED_TEXT = Object.freeze({ ...SIGN_IN_TEXT, image_unreadable: IMAGE_REJECTED_TEXT });
const INSTALL_CODES = /^claude_(not_installed|platform|cache|download|archive)$/;
import { canonicalUrl, displayPath } from "./egress.mjs";
// Pure: one Turn object per turn, fed every SDK message in order; it returns
// the event drafts to send (the page numbers them).

export const BODY_MAX = 64 * 1024;
const SUMMARY_MAX = 300;

export const cut = (s, n) => (s.length > n ? s.slice(0, n) + "…" : s);

// The workspace tools, as the page shows them.
export const TOOL_KIND = {
  workspace_list: "file",
  workspace_read: "file",
  workspace_write: "edit",
  workspace_write_notebook: "edit",
  workspace_edit_notebook: "edit",
  workspace_mkdir: "file",
  workspace_rename: "file",
  workspace_remove: "file",
  workspace_delete: "file",
  WebSearch: "web",
  WebFetch: "web",
  web_fetch: "web",
  repo_read: "web",
  repo_list: "web",
  sagebrush_docs: "web",
};

function shortName(name) {
  const m = /^mcp__sagebrush_page__(.+)$/.exec(name);
  return m ? m[1] : name;
}

export function summaryOf(name, input) {
  const n = shortName(name);
  // (S6: a web request's row shows its origin and path, never its query; a search's row never its terms)
  if (n === "web_fetch") { const u = canonicalUrl(input?.url); return u ? u.origin + displayPath(u.pathname) : "(a URL that can't be fetched)"; }
  if (n === "WebSearch") return "Anthropic";
  if (n === "WebFetch") return "(withheld)";
  if (!input || typeof input !== "object") return undefined;
  if (n === "workspace_rename") return `${input.from} → ${input.to}`;
  if (typeof input.path === "string") return input.path;
  if (typeof input.folder === "string") return input.folder;
  if (typeof input.query === "string") return cut(input.query, SUMMARY_MAX);
  if (typeof input.url === "string") return cut(input.url, SUMMARY_MAX);
  return cut(JSON.stringify(input), SUMMARY_MAX);
}

export function artifactKind(path) {
  if (/\.(md|markdown)$/i.test(path)) return { kind: "markdown" };
  // (a board: the page shows it as a board, with its Open, not as its JSON)
  if (/\.board\.json$/i.test(path)) return { kind: "board" };
  const m = /\.([A-Za-z0-9]+)$/.exec(path);
  const lang = m ? m[1].toLowerCase() : undefined;
  return { kind: "code", lang };
}

function resultText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) return content.map((c) => (c && c.type === "text" ? c.text : "")).join("");
  return "";
}

export class Turn {
  constructor(turnId, now = Date.now) {
    this.turnId = turnId;
    this.now = now;
    this.blocks = new Map(); // stream block index -> {type, id?, call?, name?, json}
    this.messages = 0;
    this.calls = new Map(); // tool_use id -> {name, input, started}
    this.finished = false;
  }

  start() {
    return [{ type: "turn_started" }];
  }

  // One SDK message: the drafts it gives.
  feed(m) {
    const out = [];
    if (!m || this.finished) return out;
    if (m.type === "stream_event" && !m.parent_tool_use_id) {
      const e = m.event;
      if (e.type === "content_block_start") {
        const b = e.content_block;
        if (b.type === "text") {
          const id = `${this.turnId}:m${this.messages++}`;
          this.blocks.set(e.index, { type: "text", id });
          out.push({ type: "message_revised", message: id, revision: 1 });
          if (b.text) out.push({ type: "text_delta", message: id, revision: 1, text: b.text });
        } else if (b.type === "thinking") {
          this.blocks.set(e.index, { type: "thinking" });
        } else if (b.type === "tool_use" || b.type === "server_tool_use") {
          this.blocks.set(e.index, { type: "tool_use", call: b.id, name: b.name, json: "" });
        }
      } else if (e.type === "content_block_delta") {
        const blk = this.blocks.get(e.index);
        const d = e.delta;
        if (!blk) return out;
        if (d.type === "text_delta" && blk.type === "text") out.push({ type: "text_delta", message: blk.id, revision: 1, text: d.text });
        else if (d.type === "thinking_delta" && blk.type === "thinking") out.push({ type: "thinking_delta", text: d.thinking });
        else if (d.type === "input_json_delta" && blk.type === "tool_use") blk.json += d.partial_json;
      } else if (e.type === "content_block_stop") {
        const blk = this.blocks.get(e.index);
        this.blocks.delete(e.index);
        if (blk?.type === "tool_use") {
          let input = {};
          try { input = blk.json ? JSON.parse(blk.json) : {}; } catch { input = {}; }
          this.calls.set(blk.call, { name: blk.name, input, started: this.now() });
          const n = shortName(blk.name);
          out.push({ type: "tool_call_started", call: blk.call, tool: TOOL_KIND[n] ?? "tool", name: n, summary: summaryOf(blk.name, input) });
        }
      }
      return out;
    }
    if (m.type === "assistant" && !m.parent_tool_use_id && m.error) {
      // (a Claude sign-in failure: one fixed reason and our words, never Claude Code's own text, #1804; said once,
      //  the result that follows doesn't say it again)
      const said = Array.isArray(m.message?.content) ? m.message.content.map((c) => (typeof c?.text === "string" ? c.text : "")).join(" ") : "";
      // (only the pinned sign-in texts: any other authentication_failed, such as a key, header or cloud credential the
      //  person set, stays authentication_failed, and the result that follows says its own text)
      // (an image the API refused: Claude Code drops it and asks again by itself, so this alone doesn't end the turn;
      //  if it does end over it, its result says so, below)
      if (imageRejected(said)) return out;
      const signIn = signInFailure(said);
      if (signIn) {
        this.signIn = signIn;
        out.push({ type: "turn_error", code: signIn, message: CLOSED_TEXT[signIn] });
        return out;
      }
      // (the model couldn't answer: say why, in words the person can act on)
      const hint = {
        oauth_org_not_allowed: "Your Claude organization doesn't allow this login.",
        billing_error: "Claude reported a billing problem with your account.",
        rate_limit: "Claude's rate limit was reached: wait a little and try again.",
        overloaded: "Claude is overloaded right now: try again in a moment.",
      }[m.error];
      out.push({ type: "turn_error", code: String(m.error), message: hint ?? `Claude reported: ${m.error}` });
      return out;
    }
    if (m.type === "user" && !m.parent_tool_use_id && Array.isArray(m.message?.content)) {
      for (const c of m.message.content) {
        if (c?.type !== "tool_result") continue;
        const call = this.calls.get(c.tool_use_id);
        if (!call) continue;
        const text = resultText(c.content);
        const n = shortName(call.name);
        out.push({
          type: "tool_call_finished",
          call: c.tool_use_id,
          status: c.is_error ? "error" : "ok",
          duration_ms: Math.max(0, this.now() - call.started),
          ...(text ? { body: cut(text, BODY_MAX), ...(text.length > BODY_MAX ? { body_cut: true } : {}) } : {}),
        });
        // A file the agent wrote is an artifact: shown beside the chat, kept in the workspace.
        if (!c.is_error && n === "workspace_write_notebook" && typeof call.input.path === "string") {
          // (a notebook: the page opens the file itself; the body is a short summary)
          const p = call.input.path;
          const cells = Array.isArray(call.input.cells) ? call.input.cells.length : 0;
          out.push({ type: "artifact", id: p, kind: "notebook", title: p.split("/").pop(), path: p, body: `${cells} cells (${call.input.mode ?? "python"})` });
        }
        if (!c.is_error && n === "workspace_write" && typeof call.input.path === "string" && typeof call.input.text === "string") {
          const p = call.input.path;
          out.push({ type: "artifact", id: p, ...artifactKind(p), title: p.split("/").pop(), path: p, body: call.input.text });
        }
        // (its result is out: release the call and its input, so a long turn holds only its unfinished calls, Codex Y10
        //  F2; a duplicate result then finds no call and says nothing, as an unknown id always did)
        this.calls.delete(c.tool_use_id);
      }
      return out;
    }
    if (m.type === "result") {
      this.finished = true;
      const u = m.usage ?? {};
      out.push({ type: "turn_usage", usage: { input_tokens: Number(u.input_tokens ?? 0), output_tokens: Number(u.output_tokens ?? 0) } });
      const signIn = m.is_error ? this.signIn ?? signInFailure(m.result) ?? imageRejected(m.result) : null;
      if (signIn) {
        // (a sign-in failure: our words once, never Claude Code's text)
        if (!this.signIn) out.push({ type: "turn_error", code: signIn, message: CLOSED_TEXT[signIn] });
        out.push({ type: "turn_finished", outcome: "error", code: signIn });
      } else if (m.subtype === "success" && m.is_error) {
        // (a result Claude marks an error: its text is Claude's own words, shown as a message, never as the error;
        //  the error says only that the turn ended so)
        const text = typeof m.result === "string" ? m.result : "";
        if (text) {
          const id = `${this.turnId}:m${this.messages++}`;
          out.push({ type: "message_revised", message: id, revision: 1 }, { type: "text_delta", message: id, revision: 1, text });
        }
        out.push({ type: "turn_error", code: "is_error", message: "Claude ended the turn with an error" });
        out.push({ type: "turn_finished", outcome: "error", code: "is_error" });
      } else if (m.subtype !== "success") {
        out.push({ type: "turn_error", code: String(m.subtype), message: m.subtype });
        out.push({ type: "turn_finished", outcome: "error", code: String(m.subtype) });
      } else {
        out.push({ type: "turn_finished", outcome: "completed" });
      }
    }
    return out;
  }

  // A turn ended by one of its own tool calls (a Delegate task's propose), before the SDK says so: that call finished
  // with `body` (if its start was seen: no call is invented), then the turn, completed. Only the drafts: the caller
  // records them with what ends the turn, then calls end(); until then the turn goes on as it was.
  closing(call, body) {
    if (this.finished) return [];
    const c = typeof call === "string" ? this.calls.get(call) : undefined;
    return [
      ...(c ? [{ type: "tool_call_finished", call, status: "ok", duration_ms: Math.max(0, this.now() - c.started), ...(body ? { body: cut(body, BODY_MAX) } : {}) }] : []),
      { type: "turn_finished", outcome: "completed" },
    ];
  }

  /** The id of the one call named `name` (its full tool name) this turn started and hasn't finished, if there is
   *  exactly one: how a tool's handler finds its own call where Claude Code doesn't pass it the call's id. */
  openCall(name) {
    const open = [...this.calls].filter(([, c]) => c.name === name);
    return open.length === 1 ? open[0][0] : undefined;
  }

  end() {
    this.finished = true;
  }

  interrupted() {
    if (this.finished) return [];
    this.finished = true;
    return [{ type: "turn_finished", outcome: "interrupted" }];
  }

  /** The turn failed: code "agent_error", or one of the closed install codes (Claude Code not installed, or its install
   *  failed), so the page can say which. */
  failed(message, code) {
    if (this.finished) return [];
    this.finished = true;
    const c = typeof code === "string" && INSTALL_CODES.test(code) ? code : "agent_error";
    return [
      { type: "turn_error", code: c, message: cut(String(message), 500) },
      { type: "turn_finished", outcome: "error", code: c },
    ];
  }
}
