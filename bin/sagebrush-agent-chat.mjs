// sagebrush-agent's chat agent (bin/sagebrush-agent.mjs loads it for everything but `host`): chat with Claude in
// Sagebrush. Runs Claude on this computer (the Claude Agent SDK, with your own Claude login) and waits for a
// Sagebrush page to pair with it over the loopback address.
//
//   npx sagebrush-agent [--port N] [--origin https://...]
//
// Then open the link it prints (or enter the code and port in the page): on <origin>/agents/ with one --origin,
// else on sagebrush.space; SAGEBRUSH_AGENT_PAGE sets the link's page instead.
//
//   sagebrush-agent --stdio
//
// is how `sagebrush remote --serve-agents --agent-cmd ...` runs it: the page is
// reached through the runner, one JSON message per line on stdin and stdout
// (stdout carries nothing else). SIGINT stops the running turns; SIGTERM, or
// the end of stdin, stops the agent.
//
//   sagebrush-agent --codex --stdio
//
// runs Codex there instead: one pinned release, fetched and checked (never the
// `codex` on PATH), as `codex app-server` with that computer's Codex login and
// settings: only over the runner, and only for a connection with shell and files on.
//
//   sagebrush-agent --pair-stdin --origin http://127.0.0.1:<port> --port 0 [--claude-path <absolute path>]
//
// is how the desktop app starts it (lib/pair-stdin.mjs): the app's own page is the only origin, the app hands the one-time
// code over stdin, and the agent prints only {"v":1,"listening":<port>} on stdout. The end of stdin stops it.

import { fileURLToPath } from "node:url";
import { AgentServer, DEFAULT_ORIGINS, TEXT, sweepLaunchDirs } from "../lib/server.mjs";
import { stdinChunks } from "../lib/stdio.mjs";
import { pairOrigin, readPairLine } from "../lib/pair-stdin.mjs";
import { stdioOutput } from "../lib/stdout-thread.mjs";
import { platformKey } from "../lib/codex-fetch.mjs";
import { baseUrlSet, lazySdkResolver, sdkOrMissing, CLAUDE_PIN, CLAUDE_PINNED, claudeBinary, claudeMode, ensureClaude, claudeSignedIn, claudeVersionProblem, cliCreateServer, cliDeleteSession, cliQuery, sdkGuard, SETUP_TEXT } from "../lib/claude-cli.mjs";


// (r2 §6: Claude is never pointed at another endpoint from here; refused before anything starts)
const baseUrls = baseUrlSet();
if (baseUrls.length) {
  console.error(`${baseUrls.join(" and ")} ${baseUrls.length > 1 ? "are" : "is"} set: sagebrush-agent doesn't run Claude against another endpoint. Unset it, then start it again.`);
  process.exit(2);
}

// An exact http(s) origin, like https://example.org or http://127.0.0.1:8000: no path, no wildcard.
function exactOrigin(s) {
  let u;
  try { u = new URL(s); } catch { u = null; }
  if (!u || (u.protocol !== "https:" && u.protocol !== "http:") || u.origin !== s) {
    console.error(`--origin needs an exact origin like https://example.org (not ${JSON.stringify(s)})`);
    process.exit(2);
  }
  return s;
}

const args = process.argv.slice(2);
let port = 0;
let stdio = false;
let codex = false;
let loopbackFlags = false;
let pairStdin = false;
let portGiven = null;
let claudePathGiven = null;
const given = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--port") { portGiven = String(args[++i]); port = Number(portGiven); loopbackFlags = true; }
  else if (args[i] === "--origin") { given.push(String(args[++i])); loopbackFlags = true; }
  else if (args[i] === "--pair-stdin") pairStdin = true;
  else if (args[i] === "--claude-path") {
    if (claudePathGiven !== null || i + 1 >= args.length) { console.error("--claude-path takes exactly one path"); process.exit(2); }
    claudePathGiven = String(args[++i]);
  } else if (args[i] === "--claude-path-reasons") {
    // (the closed list of --claude-path's refusal words, one JSON line: the desktop app mirrors it and tests it)
    if (args.length !== 1) { console.error("--claude-path-reasons takes no other argument"); process.exit(2); }
    const { CLAUDE_PATH_REASONS } = await import("../lib/claude-path.mjs");
    process.stdout.write(JSON.stringify(CLAUDE_PATH_REASONS) + "\n");
    process.exit(0);
  }
  else if (args[i] === "--stdio") stdio = true;
  else if (args[i] === "--codex") codex = true;
  else if (args[i] === "--help" || args[i] === "-h") {
    console.log("usage: sagebrush-agent [--port N] [--origin https://...]\n       (prints a link to <origin>/agents/ with one --origin, else to https://sagebrush.space/agents/;\n        SAGEBRUSH_AGENT_PAGE=<url> sets the link's page instead)\n       sagebrush-agent [--codex] --stdio   (run by sagebrush remote --serve-agents)\n       sagebrush-agent --pair-stdin --origin http://127.0.0.1:<port> --port 0   (run by the desktop app)");
    process.exit(0);
  } else {
    console.error(`unknown argument: ${args[i]}`);
    process.exit(2);
  }
}
// (--pair-stdin: exactly the app page's origin, http://127.0.0.1:<port>, never the default ones; the port the app
//  passes is 0, so the agent picks a free one and reports it; nothing else on the command line)
let origins;
if (pairStdin) {
  if (stdio || codex) {
    console.error("--pair-stdin can't be used with --stdio or --codex");
    process.exit(2);
  }
  if (given.length !== 1 || !pairOrigin(given[0])) {
    console.error("--pair-stdin needs exactly one --origin http://127.0.0.1:<port>");
    process.exit(2);
  }
  if (portGiven !== "0") {
    console.error("--pair-stdin needs --port 0");
    process.exit(2);
  }
  origins = [given[0]];
} else if (claudePathGiven !== null) {
  // (a chosen Claude Code is the app's alone: from the command line or a runner, the pinned one runs, unchanged)
  console.error("--claude-path works only with --pair-stdin (the desktop app's launch)");
  process.exit(2);
} else {
  origins = [...DEFAULT_ORIGINS, ...given.map(exactOrigin)];
}
if (codex && !stdio) {
  console.error("--codex works only with --stdio: Codex is run by sagebrush remote --serve-agents, with shell and files on");
  process.exit(2);
}
if (stdio && loopbackFlags) {
  console.error("--stdio can't be used with --port or --origin: the runner is the only peer");
  process.exit(2);
}

let query, createServer, deleteSession, client = "claude-agent-sdk", mcpSource = "sdk";
// (r3 H1: an explicit credential request that is ambiguous refuses here, before any query; it never falls back)
const claude = process.env.SAGEBRUSH_AGENT_FAKE === "1" ? null : claudeMode();
if (claude?.mode === "refuse") {
  console.error(claude.why);
  process.exit(2);
}
// (native mode's permission mode: the SDK's own settings resolver and the CLI's trust filter, with the fake model too;
//  loaded at a turn's first need, so an agent without the SDK (the pod flavor) starts, and its turn says not installed)
const resolver = lazySdkResolver();
if (process.env.SAGEBRUSH_AGENT_FAKE === "1") {
  // The fake model, for tests: chosen only by this variable, set where the agent is started; nothing the page or
  // the runner sends can choose it.
  const fake = await import("../lib/fake.mjs");
  ({ fakeQuery: query, fakeCreateServer: createServer } = fake);
  console.error("FAKE model: no Claude, for testing");
} else if (claude.mode === "cli") {
  // CLI mode (the default): every Claude turn runs the pinned Claude Code, unmodified, with this computer's own Claude
  // login (lib/claude-cli.mjs). Nothing here reads, holds or passes that login.
  client = "claude-code";
  query = cliQuery;
  if (claudePathGiven !== null) {
    // (the app's --claude-path: the Claude Code the person chose or the app downloaded, bound once and checked here as a
    //  second line (lib/claude-path.mjs), its version in the set this agent tested; re-checked before every spawn;
    //  every spawn with the built environment. A refusal is one word on stderr, exit 3; never the bundled one or PATH)
    const cp = await import("../lib/claude-path.mjs");
    const say = (e) => { if (e instanceof cp.ClaudePathError) { console.error(e.reason); process.exit(3); } throw e; };
    let bound;
    try {
      bound = cp.bindExecutable(claudePathGiven);
      await cp.claudeVersionOf(bound, [CLAUDE_PIN]);
    } catch (e) { say(e); }
    const env = cp.minimalEnv();
    const recheck = () => {
      try { return cp.recheck(bound); } catch (e) { if (e instanceof cp.ClaudePathError) console.error(e.reason); throw e; }
    };
    query = (params) => cliQuery(params, { bin: bound.path, env, recheck, boundIdentity: bound.identity });
  }
  createServer = cliCreateServer;
  deleteSession = (id) => cliDeleteSession(id);
  mcpSource = "dynamic";
} else if (claudePathGiven !== null) {
  // (a chosen Claude Code runs with the person's own Claude login: an API key or a cloud provider set here would make
  //  it SDK mode, which never runs that binary; refused rather than silently ignoring the choice)
  console.error("--claude-path runs Claude Code with your own Claude login: unset the API key or cloud provider variable");
  process.exit(2);
} else {
  // SDK mode: only where the environment selects an API key or a cloud provider; each query is held until the SDK's
  // initialize answer shows that credential and no Claude login (sdkGuard). Without the SDK (the pod flavor), each of
  // these says claude_not_installed when a turn reaches it, and the agent still starts.
  const sdk = await sdkOrMissing();
  query = sdkGuard(sdk.query, claude.select);
  deleteSession = sdk.deleteSession;
  createServer = (spec) => sdk.createSdkMcpServer({ name: spec.name, version: spec.version, tools: spec.tools.map(([name, description, shape, handler]) => sdk.tool(name, description, shape, handler)) });
}

if (stdio) {
  sweepLaunchDirs(); // (launch settings a killed agent left behind)
  const server = new AgentServer({ query, deleteSession, stdio: true, resolver, ...(codex ? { name: "Codex", client: "codex-app-server" } : { client }) });
  server.createServer = createServer;
  server.mcpSource = mcpSource;
if (client === "claude-code") { server.hooks = false; server.closedLaunch = true; } // (CLI mode: no hooks; native closed, N1)
  if (codex) {
    const { CodexBackend } = await import("../lib/codex.mjs");
    // (the fake app-server, for tests: chosen only by SAGEBRUSH_AGENT_FAKE=1, like the fake model)
    // (the real one: the pinned Codex, fetched and checked by the backend, never `codex` from PATH)
    const command = process.env.SAGEBRUSH_AGENT_FAKE === "1" ? [process.execPath, fileURLToPath(new URL("../lib/fake-codex.mjs", import.meta.url))] : null;
    server.backend = new CodexBackend(server, { command });
  }
  // (stdout: on Windows, a thread does the writes, so a runner that stops reading never blocks this process:
  //  lib/stdout-thread.mjs; elsewhere process.stdout itself)
  const output = stdioOutput();
  let stopping = false;
  const stop = async (code = 0) => {
    if (stopping) return;
    stopping = true;
    let problems;
    try { problems = await server.close(); } catch (e) { problems = [String(e?.message ?? e)]; }
    for (const p of problems) console.error(p);
    // (what the thread still holds is written first, waiting at most 500 ms for a runner that stopped reading)
    await output.flush?.(500);
    process.exit(problems.length ? 1 : code);
  };
  const fatal = (text) => { console.error(text); stop(1); };
  // (a runner that went away: nothing more can be written)
  output.on("error", () => stop(0));
  process.on("SIGINT", () => server.stopTurns());
  process.once("SIGTERM", () => stop(0));
  await server.serveStdio({ input: stdinChunks(), output, fatal });
  if (!server.stdioStarted) fatal(TEXT.badStart);
  else stop(0);
} else if (pairStdin) {
  // (the code first: a launch without a valid line never listens)
  let stopAfter = null;
  let code;
  try {
    code = await readPairLine(process.stdin, { onAfter: (why) => stopAfter ? stopAfter(why) : process.exit(1) });
  } catch (e) {
    console.error(`--pair-stdin: ${e.message}`);
    process.exit(2);
  }
  await listenLoopback({ appCode: code, onStop: (f) => { stopAfter = f; } });
} else {
await listenLoopback();
}

async function listenLoopback({ appCode = null, onStop = null } = {}) {
// (#1788, in a terminal: Claude Code that can't start, or isn't signed in, is said now, with the exact next step,
//  instead of at the first message. The app (--pair-stdin) starts the agent itself: there a turn says it, the same words)
if (!appCode && claude?.mode === "cli") {
  let bin = claudeBinary();
  // (none with the agent or in the cache: installed now, on first use, saying so as it goes; then checked as any)
  if (!bin) {
    const mb = (n) => Math.round(n / 1e6);
    const entry = CLAUDE_PINNED.platforms?.[platformKey()];
    if (entry) console.error(`Getting Claude Code ${CLAUDE_PIN} for this computer (${mb(entry.size)} MB, once)…`);
    try {
      bin = await ensureClaude({ onProgress: (got, size) => console.error(`  ${mb(got)} of ${mb(size)} MB`) });
    } catch (e) {
      console.error(`Claude Code couldn't be installed (${e.code ?? "error"}): ${e.message}`);
      process.exit(3);
    }
  }
  const why = claudeVersionProblem(bin);
  if (why) {
    console.error(why);
    process.exit(3);
  }
  if (claudeSignedIn(bin) === false) {
    console.error(SETUP_TEXT.notSignedIn);
    process.exit(3);
  }
}
sweepLaunchDirs(); // (launch settings a killed agent left behind)
const server = new AgentServer({ port, origins, query, deleteSession, client });
server.createServer = createServer;
server.mcpSource = mcpSource;
if (client === "claude-code") { server.hooks = false; server.closedLaunch = true; } // (CLI mode: no hooks; native closed, N1)
// Delegate tasks (design/workspace-agent-protocol.md §6), over this loopback pairing only: on where the tasks folder
// (~/.sagebrush/tasks) can be used, else off, saying why.  The page shows Delegate only under the person's own switch.
// (with the fake model, for tests: only in the folder SAGEBRUSH_TASKS_HOME names, else off; never the real home)
const fakeHome = process.env.SAGEBRUSH_AGENT_FAKE === "1" ? process.env.SAGEBRUSH_TASKS_HOME || null : undefined;
if (fakeHome !== null) try {
  const { TaskStore } = await import("../lib/tasks.mjs");
  const { TaskTurns, claudeProjects } = await import("../lib/task-turns.mjs");
  const { TaskRpc } = await import("../lib/task-rpc.mjs");
  const { installationId } = await import("../lib/installation.mjs");
  const { join } = await import("node:path");
  const store = fakeHome
    ? new TaskStore({ root: join(fakeHome, ".sagebrush", "tasks"), scope: installationId(fakeHome), transcripts: claudeProjects({ CLAUDE_CONFIG_DIR: join(fakeHome, ".claude") }) }).init()
    : new TaskStore({ scope: installationId(), transcripts: claudeProjects() }).init();
  // (the runner: runs a task's notebooks where this platform's pins exist and the task allows it; else refuses, saying why)
  const { TaskRunner } = await import("../lib/task-runner.mjs");
  const turns = new TaskTurns({ store, query, createServer, log: (m) => console.error(m), runner: new TaskRunner({ store }) });
  server.setTasks({ store, turns, rpc: new TaskRpc({ store, turns }) });
} catch (e) {
  console.error(`Delegate tasks are off on this computer: ${e?.message ?? e}`);
}
if (appCode) server.setAppCode(appCode);
const p = await server.listen();
if (appCode) {
  // (the one stdout line, before anything else; then stdout carries nothing: the app reads only that line, and
  //  everything else this process says goes to stderr, which the app keeps out of its general log)
  process.stdout.write(JSON.stringify({ v: 1, listening: p }) + "\n");
  console.log = console.error;
  const stop = async (why) => {
    console.error(why === "data" ? "stopping: unexpected input on stdin" : "stopping: the app is gone");
    let problems;
    try { problems = await server.close(); } catch (e) { problems = [String(e?.message ?? e)]; }
    for (const q of problems) console.error(`  ${q}`);
    process.exit(problems.length || why === "data" ? 1 : 0);
  };
  onStop(stop);
  process.once("SIGINT", () => stop("end"));
  process.once("SIGTERM", () => stop("end"));
  return;
}
// (#1620: a code that expires while no page is paired is replaced, and its link printed on one line: the newest link
//  printed always works. Set before the first code, whose expiry starts it)
server.onCodeRenewed = (c) => console.log(`The last code expired unused. To connect a page, open:  ${page}?pair=${c}&port=${p}`);
const code = server.newCode();
// The printed link: SAGEBRUSH_AGENT_PAGE if it is set; else, with exactly one --origin, that origin's /agents/; else
// sagebrush.space's. Either changes only the printed link, never the allowed origins.
const pageEnv = process.env.SAGEBRUSH_AGENT_PAGE;
const page = (pageEnv ?? (given.length === 1 ? `${given[0]}/agents/` : "https://sagebrush.space/agents/")).replace(/\/?$/, "/");
if (!/^https?:$/.test(new URL(page, "x:/").protocol)) {
  console.error("SAGEBRUSH_AGENT_PAGE must be an http(s) URL");
  process.exit(2);
}
console.log(`
Sagebrush agent: Claude on this computer, waiting for your Sagebrush page.

  Open:  ${page}?pair=${code}&port=${p}
  (or enter code ${code} and port ${p} in the page)
${pageEnv === undefined && given.length > 1 ? "  (with more than one --origin this link opens sagebrush.space: set SAGEBRUSH_AGENT_PAGE to choose the page)\n" : ""}
The code works once, for 5 minutes; a new one is printed here each time the page goes away, or the last one expires unused.
Claude uses your own Claude login, and only the workspace files you allow in the page.
Press Ctrl+C to stop (this run's conversation transcripts are deleted then).
`);
// (a fresh one-time link each time the page goes away. A new code ends only the old code; it never ends the page's
//  session or a running turn. (No terminal input is read: a background job reading its terminal would be stopped.))
const fresh = (why) => {
  const c = server.newCode();
  console.log(`
${why} To connect a page, open:

  ${page}?pair=${c}&port=${p}
  (or enter code ${c} and port ${p} in the page)

The code works once, for 5 minutes. A page that reconnects by itself doesn't need it.
`);
};
server.onPageGone = () => fresh("The page disconnected; Claude's turns go on.");

const stop = async () => {
  console.error("stopping: deleting this run's transcripts ...");
  let problems;
  try { problems = await server.close(); } catch (e) { problems = [String(e?.message ?? e)]; }
  for (const p of problems) console.error(`  ${p}`);
  console.error(problems.length ? "stopped, but see above." : "stopped; this run's transcripts are deleted.");
  process.exit(problems.length ? 1 : 0);
};
process.once("SIGINT", stop);
process.once("SIGTERM", stop);
}
