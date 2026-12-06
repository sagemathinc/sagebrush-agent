// The user-mode host's agent CLIs (ruling Dec 1 2026: the host isn't vendor-locked; claude, codex and opencode, the
// last for open-weight models): one adapter interface, the one AgentRunner (turn-runner.mjs) names, over three CLIs.
//
// - The handle: write(line) (one stream-json user line from the runner: frameLine), end(), interrupt(), sigint().
// - The events, normalized to what the runner reads: { type: "system", subtype: "init", session_id } (the agent's
//   session, resumed by the next turn), { type: "assistant", message } (a reply), { type: "result" } (the turn's work
//   is done), and { type: "stream_event" } for any other progress (it resets the stall window).
// - claude: `claude -p` stream-json both ways, a long-lived input (messages arriving mid-turn are written in), its
//   interrupt a stream-json control request. Model: --model.
// - codex: `codex exec --json` (resumed: `codex exec resume --json <thread> -`), one prompt per turn on stdin: the
//   first write starts it, and a later write in the same turn is EPIPE, so that message waits for the next turn (the
//   runner's own path). No input interrupt: Stop is SIGINT. Events: thread.started -> init, item.completed with an
//   agent_message -> assistant, turn.completed / turn.failed -> result (a failure's message is noted). Model: -m.
// - opencode: `opencode run --format json` (resumed: --session <id>), one prompt per turn on stdin, as codex. Events:
//   every one carries sessionID -> init once; text -> assistant; error -> noted; the exit -> result. Model: -m
//   <provider/model>.
// Each CLI runs as the user, inheriting the host's environment: its credential is the user's own login for that CLI,
// or its API key in the environment (ANTHROPIC_API_KEY, OPENAI_API_KEY, a provider's key for opencode), or none for a
// local model.
//
// The runtime of an agent (<state>/runtimes.json, the person's, on their host): { "<agent>" | "default": { cli,
// model?, args? } }. Without an entry, the grant's client (claude or codex) with the CLI's own default model.
//
// The agent's messaging tools (message_send, message_broadcast, message_status: agent-mcp.mjs over its endpoint, agent-endpoint.mjs) are
// given to each turn as an MCP server: claude and codex by their arguments (toolArgs), opencode by an inline config
// layer in its environment (toolEnv), never over one the person set themselves.

import fs from "node:fs";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { join } from "node:path";
import { isId } from "../index.mjs";

import { CLIENTS, CLIS, isModel } from "./clients.mjs";

export { CLIS };

/** A runtime entry's shape, or null. args: at most 32 strings, each at most 256 characters. bin: only "path", the
 *  explicit opt-in to the CLI on PATH instead of the pinned one installed on first use (cli-bins.mjs). */
export function validRuntime(r) {
  if (!r || typeof r !== "object" || Array.isArray(r)) return null;
  if (Object.keys(r).some((k) => !["cli", "model", "args", "bin"].includes(k))) return null;
  if (r.bin !== undefined && r.bin !== "path") return null;
  if (!CLIS.includes(r.cli)) return null;
  if (r.model !== undefined && !isModel(r.model)) return null;
  if (r.args !== undefined && !(Array.isArray(r.args) && r.args.length <= 32 && r.args.every((a) => typeof a === "string" && a.length <= 256))) return null;
  return { cli: r.cli, model: r.model ?? null, args: r.args ?? [], ...(r.bin === "path" ? { bin: "path" } : {}) };
}

/**
 * The agent's runtime: its own entry in <state>/runtimes.json, else that file's "default", else the grant's `client`.
 * A file or entry that isn't one refuses (null): a person's typo never silently runs another CLI.
 */
export function runtimeOf(stateDir, agent, client) {
  let file = {};
  try { file = JSON.parse(fs.readFileSync(join(stateDir, "runtimes.json"), "utf8")); } catch (e) {
    if (e?.code !== "ENOENT") return null;
  }
  if (!file || typeof file !== "object" || Array.isArray(file)) return null;
  for (const k of Object.keys(file)) if (k !== "default" && !isId(k)) return null;
  const entry = Object.hasOwn(file, agent) ? file[agent] : Object.hasOwn(file, "default") ? file.default : { cli: client };
  return validRuntime(entry);
}

/** The message for a codex without system CA certificates (it uses the system's roots; its own error says nothing of it). */
export const CA_HINT = "codex needs system CA certificates; install the ca-certificates package (or set SSL_CERT_FILE)";
/** The usual system CA bundles (Debian/Ubuntu, RHEL/Fedora, Alpine/macOS). */
const CA_FILES = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"];

/** Whether a system CA bundle is there: SSL_CERT_FILE (a file), SSL_CERT_DIR (a directory), or a usual bundle. */
export function hasCaBundle(env = process.env, fsx = fs) {
  const is = (p, dir) => { try { const st = fsx.statSync(p); return dir ? st.isDirectory() : st.isFile() && st.size > 0; } catch { return false; } };
  if (env.SSL_CERT_FILE && is(env.SSL_CERT_FILE, false)) return true;
  if (env.SSL_CERT_DIR && is(env.SSL_CERT_DIR, true)) return true;
  return CA_FILES.some((p) => is(p, false));
}

const epipe = () => Object.assign(new Error("EPIPE"), { code: "EPIPE" });
const lines = (stream, fn) => createInterface({ input: stream }).on("line", (l) => { let ev; try { ev = JSON.parse(l); } catch { return; } fn(ev); });
/** The frame's text from the runner's stream-json user line. */
const frameText = (line) => { const v = JSON.parse(line); return typeof v?.message?.content === "string" ? v.message.content : ""; };

/** The agent's messaging tools' MCP server name, and their names as claude lists them. */
export const MCP_NAME = "sagebrush";
export const MCP_TOOLS = Object.freeze(["message_send", "message_broadcast", "message_status"]);

/**
 * The CLI arguments that give a turn the agent's messaging tools (agent-mcp.mjs): `tools` { command, args } starts the
 * MCP server. claude: --mcp-config with the server and --allowedTools for its tools (each in its `=` form, one
 * value, as both options take several). codex: its config overrides, before the subcommand. opencode: none here (its
 * environment carries them, toolEnv).
 */
export function toolArgs(cli, tools) {
  if (!tools) return [];
  if (cli === "claude") {
    const config = { mcpServers: { [MCP_NAME]: { type: "stdio", command: tools.command, args: tools.args } } };
    return [`--mcp-config=${JSON.stringify(config)}`, `--allowedTools=${MCP_TOOLS.map((t) => `mcp__${MCP_NAME}__${t}`).join(",")}`];
  }
  // (TOML values: a JSON string is a TOML basic string, a JSON array of strings a TOML array)
  if (cli === "codex") return ["-c", `mcp_servers.${MCP_NAME}.command=${JSON.stringify(tools.command)}`, "-c", `mcp_servers.${MCP_NAME}.args=${JSON.stringify(tools.args)}`];
  return [];
}

/**
 * The environment of one turn's CLI: opencode's messaging tools as OPENCODE_CONFIG_CONTENT, the inline config layer it
 * merges over the person's own (the released v1 shape: mcp.<name> { type: "local", command, enabled }). A person who
 * set OPENCODE_CONFIG_CONTENT themselves keeps theirs: no tools for that turn, and `note` says why. Returns { env,
 * note? }.
 */
export function toolEnv(cli, tools, env) {
  if (cli !== "opencode" || !tools) return { env };
  if (env.OPENCODE_CONFIG_CONTENT !== undefined) return { env, note: "the messaging tools are off for opencode: OPENCODE_CONFIG_CONTENT is already set in the host's environment" };
  return { env: { ...env, OPENCODE_CONFIG_CONTENT: JSON.stringify({ mcp: { [MCP_NAME]: { type: "local", command: [tools.command, ...tools.args], enabled: true } } }) } };
}

/** The argv of one turn's CLI. `sid`: the session to resume, or null; `tools`: toolArgs's, or null. */
export function argvOf({ cli, model, args }, sid, tools = null) {
  if (cli === "claude") return ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose", ...(model ? [CLIENTS.claude.modelFlag, model] : []), ...toolArgs(cli, tools), ...args, ...(sid ? ["--resume", sid] : [])];
  if (cli === "codex") return [...toolArgs(cli, tools), "exec", ...(sid ? ["resume"] : []), "--json", "--skip-git-repo-check", ...(model ? [CLIENTS.codex.modelFlag, model] : []), ...args, ...(sid ? [sid] : []), "-"];
  if (cli === "opencode") return ["run", "--format", "json", ...(model ? [CLIENTS.opencode.modelFlag, model] : []), ...args, ...(sid ? ["--session", sid] : [])];
  throw new Error("not a cli");
}

/** codex's and opencode's events, normalized (null: dropped). `note(text)` records a CLI's own error. */
export function normalize(cli, ev, { note, seen, caMissing = false }) {
  if (cli === "codex") {
    // (its error when it can't reach its service without the system's roots: the hint instead, once)
    if (caMissing && /workspace routing discovery failed/.test(String(ev?.message ?? ev?.error?.message ?? ""))) {
      if (!seen.caHint) { seen.caHint = true; note(CA_HINT); }
      return { type: "stream_event" };
    }
    if (ev?.type === "thread.started" && typeof ev.thread_id === "string") return { type: "system", subtype: "init", session_id: ev.thread_id };
    if (ev?.type === "item.completed" && ev.item?.type === "agent_message" && typeof ev.item.text === "string") {
      return { type: "assistant", message: { role: "assistant", content: [{ type: "text", text: ev.item.text }] } };
    }
    if (ev?.type === "turn.completed") return { type: "result", subtype: "success" };
    if (ev?.type === "turn.failed") { note(String(ev.error?.message ?? "the turn failed")); return { type: "result", subtype: "error" }; }
    return typeof ev?.type === "string" ? { type: "stream_event" } : null;
  }
  if (cli === "opencode") {
    const out = [];
    if (typeof ev?.sessionID === "string" && !seen.session) { seen.session = true; out.push({ type: "system", subtype: "init", session_id: ev.sessionID }); }
    if (ev?.type === "text" && typeof ev.part?.text === "string") out.push({ type: "assistant", message: { role: "assistant", content: [{ type: "text", text: ev.part.text }] } });
    else if (ev?.type === "error") { note(String(ev.error?.data?.message ?? ev.error?.name ?? "error")); out.push({ type: "stream_event" }); }
    else if (typeof ev?.type === "string") out.push({ type: "stream_event" });
    return out;
  }
  return ev;
}

/**
 * One agent's CLI adapter. `runtime`: runtimeOf's; `bin`: the binary (default: the CLI's name, on PATH); `tools()`:
 * the messaging tools' MCP server for this turn ({ command, args }), or null for none. Each event
 * goes to onEvent(ev, handle), a CLI's own error message to onNote(text), the exit to onExit(handle).
 */
export function cliAdapter({ runtime, bin = runtime.cli, cwd, env = process.env, session = () => null, tools = () => null, onGroup = () => {}, onEvent, onExit, onNote = () => {}, spawnFn = spawn }) {
  const { cli } = runtime;
  let noted = false;
  const start = (sid, stdin = "pipe") => {
    const t = tools();
    const te = toolEnv(cli, t, env);
    if (te.note && !noted) { noted = true; onNote(te.note); }
    const p = spawnFn(bin, argvOf(runtime, sid, t), { cwd, env: te.env, detached: true, stdio: [stdin, "pipe", "ignore"] });
    if (Number.isSafeInteger(p.pid)) onGroup(p.pid);
    return p;
  };
  // (a one-prompt CLI's input: the prompt in a 0600 file, opened as its stdin and unlinked at once. Node's "pipe" is a
  //  socket, which opencode's runtime doesn't read as input: run under the host, it saw no prompt and printed nothing)
  const promptFd = (text) => {
    const path = join(cwd, `.prompt-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}`);
    const w = fs.openSync(path, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    try { fs.writeSync(w, text); } finally { fs.closeSync(w); }
    const fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    fs.unlinkSync(path);
    return fd;
  };
  if (cli === "claude") {
    return {
      spawn() {
        const p = start(session());
        // (a binary that couldn't be started has no pid (Node reports its "error" later): nothing is written to it, so
        //  the turn's messages stay queued, never marked delivered)
        let open = Number.isSafeInteger(p.pid), n = 0, done = false;
        const closed = () => !open || p.stdin.destroyed || p.stdin.writableEnded;
        const handle = {
          pid: p.pid,
          write(line) { if (closed()) throw epipe(); p.stdin.write(`${line}\n`); },
          end() { open = false; p.stdin.end(); },
          interrupt() {
            if (closed()) throw epipe();
            p.stdin.write(`${JSON.stringify({ type: "control_request", request_id: `stop-${++n}`, request: { subtype: "interrupt" } })}\n`);
          },
          sigint() { try { process.kill(-p.pid, "SIGINT"); } catch { /* (gone) */ } },
        };
        p.stdin.on("error", () => { open = false; });
        lines(p.stdout, (ev) => onEvent(ev, handle));
        const exited = () => { if (!done) { done = true; open = false; onExit(handle); } };
        p.on("exit", exited);
        p.on("error", exited); // (the binary couldn't be started)
        return handle;
      },
    };
  }
  // codex and opencode: one prompt per turn, the process started by the turn's first write.
  return {
    spawn() {
      let p = null, done = false, resulted = false;
      const seen = { session: false, caMissing: cli === "codex" && !hasCaBundle(env) };
      const emit = (ev) => { if (ev?.type === "result") resulted = true; onEvent(ev, handle); };
      const handle = {
        get pid() { return p?.pid; },
        write(line) {
          if (p !== null) throw epipe(); // (a second message in this turn: it waits for the next one)
          const fd = promptFd(frameText(line));
          try { p = start(session(), fd); } finally { fs.closeSync(fd); }
          lines(p.stdout, (ev) => { const n = normalize(cli, ev, { note: onNote, seen, caMissing: seen.caMissing }); for (const x of Array.isArray(n) ? n : n ? [n] : []) emit(x); });
          const exited = (code) => {
            if (done) return;
            done = true;
            if (!resulted) {
              if (code !== 0) onNote(`${cli} exited ${code ?? "without starting"}`);
              emit({ type: "result", subtype: code === 0 ? "success" : "error" }); // (opencode's end, or a CLI that ended early)
            }
            onExit(handle);
          };
          p.on("exit", (code) => exited(code));
          p.on("error", () => exited(null));
          // (a binary that couldn't be started has no pid: the write fails, so the message stays queued for the next turn
          //  rather than being acked into a CLI that never ran; its "error" still ends this turn)
          if (!Number.isSafeInteger(p.pid)) throw epipe();
        },
        end() { /* (its input was closed at the first write) */ },
        interrupt() { throw epipe(); }, // (no input interrupt: the runner sends SIGINT)
        sigint() { if (p?.pid) { try { process.kill(-p.pid, "SIGINT"); } catch { /* (gone) */ } } },
      };
      return handle;
    },
  };
}
