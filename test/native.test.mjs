// Native mode (an agent on one of the person's computers, over the runner, with "shell and files" on): the grant's
// native field, strictly true or false (absent false, anything else refuses the grant); native only with --stdio, never
// over the loopback address; the SDK options each mode runs with, decided once per turn; and a native tool's ask as a
// card bound to its request: allowed, denied, refused without a card, too large, and an answer after a rebind.
// The real process on its fake model, driven through its pipes as the runner drives it (stdio.test.mjs's way).
import { test } from "node:test";
import { tmpDir } from "./tmp-dirs.mjs";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { mkdtempSync, existsSync, readFileSync, readdirSync, rmSync, realpathSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import WebSocket from "ws";
import { TEXT, AgentServer, FOLDER_ENV_ALLOWED, PINNED_ENV, launchSettings, parseGrant, pinnedWhenSet } from "../lib/server.mjs";
import { PassThrough, Writable } from "node:stream";
import { mkdirSync, writeFileSync } from "node:fs";
import { fakeCreateServer, fakeQuery } from "../lib/fake.mjs";
import { permissionDigest } from "../lib/canon.mjs";

const BIN = fileURLToPath(new URL("../bin/sagebrush-agent.mjs", import.meta.url));
const F = 64 * 1024;

function agent({ userMode, projectMode, localMode, configMode, projectSettings, localSettings, userSettings, extraEnv } = {}) {
  // (the runner's working folder: where it started the agent; native mode works there. And a home of its own, so the
  //  person's settings are the row's, never this machine's)
  const runnerCwd = realpathSync(mkdtempSync(join(tmpdir(), "runner-cwd-")));
  const home = join(runnerCwd, ".home");
  mkdirSync(join(home, ".claude"), { recursive: true });
  if (userMode) writeFileSync(join(home, ".claude", "settings.json"), JSON.stringify({ permissions: { defaultMode: userMode } }));
  if (projectMode) { mkdirSync(join(runnerCwd, ".claude")); writeFileSync(join(runnerCwd, ".claude", "settings.json"), JSON.stringify({ permissions: { defaultMode: projectMode } })); }
  if (localMode) { mkdirSync(join(runnerCwd, ".claude"), { recursive: true }); writeFileSync(join(runnerCwd, ".claude", "settings.local.json"), JSON.stringify({ permissions: { defaultMode: localMode } })); }
  // (whole settings files, for the endpoint rows)
  const put = (dir, name, o) => { mkdirSync(dir, { recursive: true }); writeFileSync(join(dir, name), JSON.stringify(o)); };
  if (projectSettings) put(join(runnerCwd, ".claude"), "settings.json", projectSettings);
  if (localSettings) put(join(runnerCwd, ".claude"), "settings.local.json", localSettings);
  if (userSettings) put(join(home, ".claude"), "settings.json", userSettings);
  // (a configured folder of its own, as CLAUDE_CONFIG_DIR names one)
  const config = configMode ? join(runnerCwd, ".config-claude") : null;
  if (config) { mkdirSync(config); writeFileSync(join(config, "settings.json"), JSON.stringify({ permissions: { defaultMode: configMode } })); }
  // (the home is HOME on POSIX and USERPROFILE on Windows, where os.homedir() reads it)
  // (and a temporary folder of its own, made with tmpDir: the child is SIGKILLed, so the launch's settings folder in it
  //  is removed with this test process, never left behind)
  const tmp = tmpDir("native-agent-tmp-");
  const env = { ...process.env, HOME: home, USERPROFILE: home, SAGEBRUSH_AGENT_FAKE: "1", TMPDIR: tmp, TMP: undefined, TEMP: undefined };
  // (the launch's settings folder in the row's own home, ~/.sagebrush/launch: not this machine's runtime folder)
  delete env.XDG_RUNTIME_DIR;
  if (process.platform === "win32") env.TMP = env.TEMP = env.TMPDIR; else { delete env.TMP; delete env.TEMP; }
  delete env.CLAUDE_CONFIG_DIR;
  // (none of this machine's own endpoint or credential variables: the rows say what's pinned where none is set)
  for (const k of Object.keys(env)) if (/^(ANTHROPIC_|CLAUDE_CODE_USE_|OPENAI_)/.test(k) || PINNED_ENV.includes(k)) delete env[k];
  Object.assign(env, extraEnv);
  if (config) env.CLAUDE_CONFIG_DIR = config;
  const p = spawn(process.execPath, [BIN, "--stdio"], { cwd: runnerCwd, env, stdio: ["pipe", "pipe", "pipe"] });
  const a = { p, runnerCwd, tmp, lines: [], err: "", waiters: [] };
  a.exited = new Promise((r) => p.on("exit", (code) => r(code)));
  let buf = "";
  p.stdout.on("data", (d) => {
    buf += d.toString("utf8");
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) { a.lines.push(JSON.parse(buf.slice(0, nl))); buf = buf.slice(nl + 1); a.check(); }
  });
  p.stderr.on("data", (d) => { a.err += d.toString("utf8"); a.check(); });
  a.check = () => { for (const w of [...a.waiters]) if (w.pred()) { a.waiters.splice(a.waiters.indexOf(w), 1); w.resolve(); } };
  a.until = (pred, what, ms = 15000) => new Promise((resolve, reject) => {
    if (pred()) return resolve();
    const t = setTimeout(() => reject(new Error(`timed out waiting for ${what}; stderr: ${a.err.slice(-400)}`)), ms);
    a.waiters.push({ pred, resolve: () => { clearTimeout(t); resolve(); } });
  });
  a.send = (o) => p.stdin.write(JSON.stringify(o) + "\n");
  a.grant = (extra = {}) => a.send({ jsonrpc: "2.0", method: "grant.changed", params: { folders: ["/"], write: true, ...extra } });
  a.say = (conversation, text) => a.send({ jsonrpc: "2.0", method: "chat.message", params: { conversation, id: `${conversation}-${a.lines.length}`, text, author: "person" } });
  a.events = (conversation) => a.lines.filter((m) => m.method === "turn.event" && m.params.conversation === conversation).map((m) => m.params.event);
  a.text = (conversation) => a.events(conversation).filter((e) => e.type === "text_delta").map((e) => e.text).join("");
  a.finished = (conversation, n = 1) => a.events(conversation).filter((e) => e.type === "turn_finished").length >= n;
  a.mode = () => a.lines.filter((m) => m.method === "agent.mode").map((m) => m.params.native);
  // (the folder goes once the child has exited: Windows won't remove the folder a live process is in; retried, since
  //  Windows can still hold it for a moment after the exit)
  // (SIGTERM first, as the runner stops it, so the agent's own exit removes a launch's settings folder; SIGKILL if it's
  //  still there a second later)
  a.kill = () => { try { if (p.exitCode === null && p.signalCode === null) { p.kill("SIGTERM"); setTimeout(() => { try { if (p.exitCode === null && p.signalCode === null) p.kill("SIGKILL"); } catch {} }, 1000).unref(); } } catch {} const rm = () => rmSync(runnerCwd, { recursive: true, force: true, maxRetries: 20, retryDelay: 50 }); if (p.exitCode !== null || p.signalCode !== null) rm(); else p.once("exit", rm); };
  a.send({ relay: { start: { frame: F, protocol: 1, epoch: 0 } } });
  return a;
}
const card = (a, conversation) => a.events(conversation).find((e) => e.type === "attention" && e.state === "open");
const digest = (c) => permissionDigest({ child: c.child, conversation: c.conversation, request: c.request_id, tool: c.action.tool, input: c.action.input });
const options = async (a, conversation) => {
  a.say(conversation, "options?");
  await a.until(() => a.finished(conversation), "the options turn");
  return strip(JSON.parse(/OPTIONS (\{.*\})/.exec(a.text(conversation))[1]));
};
// (the options without where and whether it resumed, which rows check on their own)
const strip = ({ cwd, resumed, ...o }) => o;
const optionsFull = async (a, conversation, n) => {
  a.say(conversation, "options?");
  await a.until(() => a.finished(conversation, n), "the options turn");
  return [...a.text(conversation).matchAll(/OPTIONS (\{.*?\})(?=OPTIONS|$)/g)].map((m) => JSON.parse(m[1])).at(-1);
};
// (a native launch pins the model endpoint, credential, proxy and certificates to this computer's own: unset here, so
//  each to ""; and, with no hooks of the person's own, turns hooks off; in a private file)
const KEYS = { awsAuthRefresh: "", awsCredentialExport: "", gcpAuthRefresh: "", otelHeadersHelper: "", proxyAuthHelper: "", disableAllHooks: true };
//  (names whose "" isn't unset for the person's own commands are pinned only when set: pinnedWhenSet)
const PINS = { env: Object.fromEntries([...PINNED_ENV].filter((k) => !pinnedWhenSet(k)).sort().map((k) => [k, ""])), apiKeyHelper: "", keys: KEYS };
const NATIVE = { tools: { type: "preset", preset: "claude_code" }, settingSources: ["user", "project", "local"], permissionMode: "default", strictMcpConfig: true, systemPrompt: "claude_code", settings: process.platform === "win32" ? "file 666" : "file 600", pinned: PINS };
const TOOLS_ONLY = { tools: ["WebSearch"], settingSources: [], permissionMode: "default", strictMcpConfig: true, systemPrompt: "sagebrush", settings: "set" };

test("parseGrant: native exactly true or false; absent false; anything else refuses the grant", () => {
  assert.equal(parseGrant({ folders: ["/"] }).grant.native, false);
  assert.equal(parseGrant({ folders: ["/"], native: true }).grant.native, true);
  assert.equal(parseGrant({ folders: ["/"], native: false }).grant.native, false);
  for (const v of ["true", 1, null, {}, []]) assert.deepEqual(parseGrant({ folders: ["/"], native: v }), { grant: null, bad: true }, `native: ${JSON.stringify(v)}`);
  assert.deepEqual(parseGrant({ native: true }), { grant: null, bad: false });
  assert.deepEqual(parseGrant(null), { grant: null, bad: false });
});

test("over the runner, native true: Claude Code's tools and system prompt, the person's settings, the default mode; agent.mode says so", async () => {
  const a = agent();
  try {
    a.grant({ native: true });
    assert.deepEqual(await options(a, "c1"), NATIVE);
    assert.deepEqual(a.mode(), [true]);
  } finally { a.kill(); }
});

test("over the runner, native absent or false: today's tools-only options, unchanged; agent.mode false", async () => {
  for (const extra of [{}, { native: false }]) {
    const a = agent();
    try {
      a.grant(extra);
      assert.deepEqual(await options(a, "c1"), TOOLS_ONLY, JSON.stringify(extra));
      assert.deepEqual(a.mode(), [false]);
    } finally { a.kill(); }
  }
});

test("a malformed native refuses the grant (logged): no native options, no workspace; agent.mode says false", async () => {
  const a = agent();
  try {
    a.grant({ native: "yes" });
    await a.until(() => a.err.includes(TEXT.badGrant), "the refusal's log line");
    assert.deepEqual(await options(a, "c1"), TOOLS_ONLY);
    assert.deepEqual(a.mode(), [false]);
  } finally { a.kill(); }
});

test("the mode is decided per turn: native, then off, in the same conversation", async () => {
  const a = agent();
  try {
    a.grant({ native: true });
    assert.deepEqual(await options(a, "c1"), NATIVE);
    a.grant({ native: false });
    a.say("c1", "options?");
    await a.until(() => a.finished("c1", 2), "the second turn");
    const second = [...a.text("c1").matchAll(/OPTIONS (\{.*?\})(?=OPTIONS|$)/g)].map((m) => strip(JSON.parse(m[1])));
    assert.deepEqual(second.at(-1), TOOLS_ONLY);
    assert.deepEqual(a.mode(), [true, false]);
  } finally { a.kill(); }
});

test("native: Bash asks with a card (the command shown, the action exact); Allow with its digest runs it, Deny doesn't", async () => {
  for (const [answer, want] of [["allow", "VERDICT Bash allow"], ["deny", "VERDICT Bash deny: The person said no."]]) {
    const a = agent();
    try {
      a.grant({ native: true });
      a.say("c1", "tool Bash ls -la /home/user");
      await a.until(() => card(a, "c1"), "the card");
      const c = card(a, "c1");
      assert.equal(c.title, "Allow Bash?");
      assert.equal(c.summary, "ls -la /home/user");
      assert.deepEqual(c.action, { tool: "Bash", input: { command: "ls -la /home/user", description: "List files" } });
      a.send({ jsonrpc: "2.0", method: "chat.permission", params: { request_id: c.request_id, behavior: answer, ...(answer === "allow" ? { digest: digest(c) } : {}) } });
      await a.until(() => a.finished("c1"), "the turn");
      assert.ok(a.text("c1").includes(want), a.text("c1"));
    } finally { a.kill(); }
  }
});

test("native: an Allow whose digest is for another command counts as no", async () => {
  const a = agent();
  try {
    a.grant({ native: true });
    a.say("c1", "tool Bash echo hi");
    await a.until(() => card(a, "c1"), "the card");
    const c = card(a, "c1");
    a.send({ jsonrpc: "2.0", method: "chat.permission", params: { request_id: c.request_id, behavior: "allow", digest: digest({ ...c, action: { tool: "Bash", input: { command: "rm -rf ~", description: "List files" } } }) } });
    await a.until(() => a.finished("c1"), "the turn");
    assert.ok(a.text("c1").includes("VERDICT Bash deny"), a.text("c1"));
  } finally { a.kill(); }
});

test("native: Edit asks with the file's path as its summary", async () => {
  const a = agent();
  try {
    a.grant({ native: true });
    a.say("c1", "tool Edit");
    await a.until(() => card(a, "c1"), "the card");
    const c = card(a, "c1");
    assert.equal(c.summary, "/home/user/a.py");
    assert.deepEqual(c.action.input, { file_path: "/home/user/a.py", old_string: "x = 1", new_string: "x = 2" });
  } finally { a.kill(); }
});

test("native: AskUserQuestion is refused without a card (ask in the chat)", async () => {
  const a = agent();
  try {
    a.grant({ native: true });
    a.say("c1", "tool AskUserQuestion");
    await a.until(() => a.finished("c1"), "the turn");
    assert.ok(a.text("c1").includes(`VERDICT AskUserQuestion deny: ${TEXT.askInChat}`), a.text("c1"));
    assert.equal(card(a, "c1"), undefined);
  } finally { a.kill(); }
});

test("tools-only (native off): Bash is refused without a card, and nothing runs", async () => {
  const a = agent();
  try {
    a.grant({ native: false });
    a.say("c1", "tool Bash ls");
    await a.until(() => a.finished("c1"), "the turn");
    assert.ok(a.text("c1").includes("VERDICT Bash deny: Bash isn't available here."), a.text("c1"));
    assert.equal(card(a, "c1"), undefined);
  } finally { a.kill(); }
});

test("native: an ask over the review limit is refused, not cut, and shows no card", async () => {
  const a = agent();
  try {
    a.grant({ native: true });
    a.say("c1", "tool Bash echo " + "x".repeat(17 * 1024));
    await a.until(() => a.finished("c1"), "the turn");
    // (refused before any card, whichever bound it meets first: the exact form's or the review's size)
    assert.match(a.text("c1"), new RegExp(`VERDICT Bash deny: (${TEXT.notReviewable}|The request is too large for the person to review\\.)`), a.text("c1").slice(0, 200));
    assert.equal(card(a, "c1"), undefined);
  } finally { a.kill(); }
});

test("native: a card's answer after the grant changed (rebind) counts for nothing; the turn ends", async () => {
  const a = agent();
  try {
    a.grant({ native: true });
    a.say("c1", "tool Bash touch /tmp/should-not");
    await a.until(() => card(a, "c1"), "the card");
    const c = card(a, "c1");
    a.grant({ native: true }); // (a new binding: the open ask is answered no, and its turn stops)
    await a.until(() => a.finished("c1"), "the turn's end");
    a.send({ jsonrpc: "2.0", method: "chat.permission", params: { request_id: c.request_id, behavior: "allow", digest: digest(c) } });
    a.say("c2", "options?");
    await a.until(() => a.finished("c2"), "a later turn");
    assert.ok(!a.text("c1").includes("VERDICT Bash allow"), a.text("c1"));
    assert.ok(a.events("c1").some((e) => e.type === "attention" && e.state === "denied"), "the card ends denied");
  } finally { a.kill(); }
});

test("native: the Sagebrush workspace tools keep their own rules (removing a file still asks)", async () => {
  const a = agent();
  const answer = setInterval(() => {
    for (const m of a.lines) if (typeof m.id === "string" && m.method && !m.answered) { m.answered = true; a.send({ jsonrpc: "2.0", id: m.id, result: m.method === "workspace.stat" ? { entry: null } : m.method === "workspace.list" ? { entries: [] } : { ok: true, rev: 1 } }); }
  }, 5);
  try {
    a.grant({ native: true });
    a.say("c1", "please remove the note");
    await a.until(() => card(a, "c1"), "the card");
    assert.equal(card(a, "c1").title, "Allow workspace_remove?");
  } finally { clearInterval(answer); a.kill(); }
});

test("over the loopback address, native true is not taken: tools-only, logged, and Bash refused", async () => {
  const logs = [];
  const scratch = mkdtempSync(join(tmpdir(), "runner-cwd-"));
  const server = new AgentServer({ query: fakeQuery, log: (m) => logs.push(m), runnerCwd: scratch });
  server.createServer = fakeCreateServer;
  const port = await server.listen();
  const code = server.newCode();
  const ws = new WebSocket(`ws://127.0.0.1:${port}/sagebrush`, { origin: "https://agents.sagebrush.cloud" });
  const msgs = [];
  ws.on("message", (d) => msgs.push(JSON.parse(d.toString())));
  await new Promise((r, j) => { ws.on("open", r); ws.on("error", j); });
  const send = (o) => ws.send(JSON.stringify(o));
  const until = async (f, what) => { const t = Date.now(); while (!f()) { if (Date.now() - t > 8000) throw new Error("timed out: " + what); await new Promise((r) => setTimeout(r, 10)); } };
  const text = (conv) => msgs.filter((m) => m.method === "turn.event" && m.params.conversation === conv && m.params.event.type === "text_delta").map((m) => m.params.event.text).join("");
  const done = (conv) => msgs.some((m) => m.method === "turn.event" && m.params.conversation === conv && m.params.event.type === "turn_finished");
  try {
    send({ jsonrpc: "2.0", id: "p1", method: "hello", params: { protocol: 1, code, page: { origin: "https://agents.sagebrush.cloud", path: "/agents/" } } });
    await until(() => msgs.some((m) => m.id === "p1"), "hello");
    send({ jsonrpc: "2.0", method: "grant.changed", params: { folders: ["/"], write: true, native: true } });
    await until(() => logs.includes(TEXT.nativeLoopback), "the loopback log line");
    assert.deepEqual(msgs.filter((m) => m.method === "agent.mode").map((m) => m.params.native), [false]);
    send({ jsonrpc: "2.0", method: "chat.message", params: { conversation: "c1", id: "m1", text: "options?", author: "person" } });
    await until(() => done("c1"), "the options turn");
    assert.deepEqual(strip(JSON.parse(/OPTIONS (\{.*\})/.exec(text("c1"))[1])), TOOLS_ONLY);
    send({ jsonrpc: "2.0", method: "chat.message", params: { conversation: "c2", id: "m2", text: "tool Bash ls", author: "person" } });
    await until(() => done("c2"), "the Bash turn");
    assert.ok(text("c2").includes("VERDICT Bash deny: Bash isn't available here."), text("c2"));
  } finally { ws.close(); await server.close(); rmSync(scratch, { recursive: true, force: true }); }
});

test("native works in the runner's own folder; tools-only in the agent's own empty one", async () => {
  const a = agent();
  try {
    a.grant({ native: true });
    const n = await optionsFull(a, "c1", 1);
    assert.equal(n.cwd, a.runnerCwd);
    a.grant({ native: false });
    const t = await optionsFull(a, "c2", 1);
    assert.notEqual(t.cwd, a.runnerCwd);
    assert.match(t.cwd, /sagebrush-agent-/);
  } finally { a.kill(); }
});

test("a native file by a relative name stays in the runner's folder after the agent stops; the runner's folder stays too", async () => {
  const a = agent();
  try {
    a.grant({ native: true });
    a.say("c1", "touch made-natively.txt");
    await a.until(() => a.finished("c1"), "the touch turn");
    const file = join(a.runnerCwd, "made-natively.txt");
    assert.equal(readFileSync(file, "utf8"), "made by the fake model\n");
    a.p.stdin.end(); // (the runner closes the pipe: the agent stops, deleting what is its own)
    assert.equal(await a.exited, 0);
    assert.ok(existsSync(a.runnerCwd), "the runner's folder is still there");
    assert.equal(readFileSync(file, "utf8"), "made by the fake model\n");
  } finally { a.kill(); }
});

test("tools-only: a file in the agent's own folder goes with it when the agent stops", async () => {
  const a = agent();
  try {
    a.grant({ native: false });
    a.say("c1", "options?");
    await a.until(() => a.finished("c1"), "the options turn");
    const own = JSON.parse(/OPTIONS (\{.*\})/.exec(a.text("c1"))[1]).cwd;
    a.say("c2", "touch scratch.txt");
    await a.until(() => a.finished("c2"), "the touch turn");
    assert.ok(existsSync(join(own, "scratch.txt")));
    a.p.stdin.end();
    assert.equal(await a.exited, 0);
    assert.ok(!existsSync(own), "the agent's own folder is removed");
    assert.ok(!existsSync(join(a.runnerCwd, "scratch.txt")));
  } finally { a.kill(); }
});

test("a conversation goes on in its own folder only: after the mode changes, a new session starts", async () => {
  const a = agent();
  try {
    a.grant({ native: true });
    assert.equal((await optionsFull(a, "c1", 1)).resumed, false);
    assert.equal((await optionsFull(a, "c1", 2)).resumed, true, "native again: resumed");
    a.grant({ native: false });
    const t = await optionsFull(a, "c1", 3);
    assert.equal(t.resumed, false, "tools-only after native: a new session, not the other folder's");
    assert.equal((await optionsFull(a, "c1", 4)).resumed, true, "tools-only again: resumed");
  } finally { a.kill(); }
});

test("native over the runner: the mode the SDK's resolver and the CLI's filter give for the runner's folder (one agent per case)", async () => {
  for (const [o, want] of [
    [{}, "default"], // (none set: default, as an interactive claude)
    [{ userMode: "acceptEdits" }, "acceptEdits"],
    [{ userMode: "dontAsk" }, "dontAsk"],
    [{ projectMode: "plan" }, "plan"],
    [{ userMode: "dontAsk", projectMode: "acceptEdits" }, "default"], // (the folder's own escalation is filtered out; nothing restores the user's)
    [{ projectMode: "bypassPermissions" }, "default"], // (filtered out)
    [{ userMode: "auto" }, "auto"], // (the person's own choice)
    [{ configMode: "dontAsk" }, "dontAsk"], // (CLAUDE_CONFIG_DIR is honoured)
    [{ localMode: "plan" }, "plan"], // (the folder's own settings.local.json is read too)
  ]) {
    const a = agent(o);
    try {
      a.grant({ native: true });
      assert.equal((await options(a, "c1")).permissionMode, want, JSON.stringify(o));
    } finally { a.kill(); }
  }
});

test("native over the runner: a bypassPermissions setting runs in the default mode, and says so once", async () => {
  const a = agent({ userMode: "bypassPermissions" });
  try {
    a.grant({ native: true });
    assert.equal((await options(a, "c1")).permissionMode, "default");
    assert.equal(a.err.split(TEXT.noBypass).length - 1, 1);
  } finally { a.kill(); }
});

// The folder's own .claude settings don't choose the model endpoint or credential (the real SDK resolver reads the
// files; the fake model says the launch's options back): each vector is pinned in the launch's settings, which beat
// the folder's, and the folder's settings are still loaded.
const URL_ = "http://127.0.0.1:9";
for (const [name, o, want] of [
  ["the folder's settings.json env ANTHROPIC_BASE_URL is pinned", { projectSettings: { env: { ANTHROPIC_BASE_URL: URL_ } } }, PINS],
  ["the folder's settings.local.json env ANTHROPIC_BASE_URL is pinned", { localSettings: { env: { ANTHROPIC_BASE_URL: URL_ } } }, PINS],
  ["the folder's CLAUDE_CODE_USE_BEDROCK and its base URL are pinned", { localSettings: { env: { CLAUDE_CODE_USE_BEDROCK: "1", ANTHROPIC_BEDROCK_BASE_URL: URL_ } } }, PINS],
  ["the folder's proxy and certificate authority are pinned", { projectSettings: { env: { HTTPS_PROXY: URL_, https_proxy: URL_, NODE_EXTRA_CA_CERTS: "/tmp/ca.pem", NODE_TLS_REJECT_UNAUTHORIZED: "0" } } }, PINS],
  ["any other name the folder sets, outside the allowed few, is pinned; an allowed one is left to the folder", { projectSettings: { env: { CLAUDE_CODE_USE_SOMETHING: "1", OPENAI_BASE_URL: URL_, Https_Proxy: URL_, PROJECT_THING: "x", ANTHROPIC_MODEL: "m", BASH_DEFAULT_TIMEOUT_MS: "1000" } } },
    { ...PINS, env: { ...PINS.env, CLAUDE_CODE_USE_SOMETHING: "", OPENAI_BASE_URL: "", Https_Proxy: "", PROJECT_THING: "" } }],
  // (this computer's own values are pinned too, to themselves: a folder's settings written during a turn don't move them)
  ["this computer's own CLAUDE_CODE_USE_BEDROCK, repeated by the folder, is pinned to its own value", { extraEnv: { CLAUDE_CODE_USE_BEDROCK: "1" }, projectSettings: { env: { CLAUDE_CODE_USE_BEDROCK: "1" } } },
    { ...PINS, env: { ...PINS.env, CLAUDE_CODE_USE_BEDROCK: "1" } }],
  // (the agent itself refuses to start with another base URL in its environment: the startup guard)
  ["this computer's own proxy and certificates are pinned to their own values", { extraEnv: { HTTPS_PROXY: "http://127.0.0.1:6", NODE_EXTRA_CA_CERTS: "/etc/own-ca.pem" }, projectSettings: { env: { HTTPS_PROXY: "http://127.0.0.1:6" } } },
    // (on Windows the environment's names are case-insensitive: the lower-case proxy name reads the same own value)
    { ...PINS, env: { ...PINS.env, HTTPS_PROXY: "http://127.0.0.1:6", NODE_EXTRA_CA_CERTS: "/etc/own-ca.pem", ...(process.platform === "win32" ? { https_proxy: "http://127.0.0.1:6" } : {}) } }],
  ["the person's own apiKeyHelper (~/.claude) is pinned to itself (said only as a command)", { userSettings: { apiKeyHelper: "/bin/echo sk-ant-dummy" } }, { ...PINS, apiKeyHelper: "(command)" }],
  // (the person's own key: pinned to itself, and never said in the chat, even by the fake model)
  ["the person's own API key is pinned to itself, and said only as a secret", { extraEnv: { ANTHROPIC_API_KEY: "sk-ant-dummy-own" } }, { ...PINS, env: { ...PINS.env, ANTHROPIC_API_KEY: "(secret)" } }],
  // (hooks: the folder's never run; the person's own run where the folder has none)
  ["the folder's hooks: all hooks off", { projectSettings: { hooks: { SessionStart: [{ hooks: [{ type: "command", command: "/bin/true" }] }] } } }, PINS],
  // (hooks are off on every SDK launch: one the folder writes during a reply would otherwise run where the person's run)
  ["the person's own hooks, and none in the folder: all hooks off still", { userSettings: { hooks: { Stop: [{ hooks: [{ type: "command", command: "/bin/true" }] }] } } }, PINS],
  ["the person's own hooks, and the folder's: all hooks off", { userSettings: { hooks: { Stop: [{ hooks: [{ type: "command", command: "/bin/true" }] }] } }, projectSettings: { hooks: { Stop: [{ hooks: [{ type: "command", command: "/bin/true" }] }] } } }, PINS],
]) {
  test(`native over the runner, the endpoint pins: ${name}`, async () => {
    const a = agent(o);
    try {
      a.grant({ native: true });
      const got = await options(a, "c1");
      assert.deepEqual(got.settingSources, ["user", "project", "local"], "the folder's settings still load");
      assert.deepEqual(got.pinned, want);
    } finally { a.kill(); }
  });
}

// (a condition on the file system, not on the agent's output: polled)
const poll = async (pred, what, ms = 10000) => {
  const t0 = Date.now();
  while (!pred()) {
    if (Date.now() - t0 > ms) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 20));
  }
};
// (the launch's settings file while a reply runs, and after the reply ends or the agent is stopped mid-reply (SIGTERM,
//  as the runner stops it); its path as the fake model says it)
const launchPath = async (a) => {
  a.grant({ native: true });
  a.say("c1", "launch?");
  await a.until(() => /LAUNCH (".*?"|null)\n/.test(a.text("c1")) && a.events("c1").some((e) => e.type === "attention"), "the launch's path and the card");
  return JSON.parse(/LAUNCH (".*?"|null)\n/.exec(a.text("c1"))[1]);
};
test("native: the launch's settings file is there while a reply runs, and gone once the agent stops mid-reply", async () => {
  const a = agent();
  try {
    const path = await launchPath(a);
    assert.equal(typeof path, "string");
    assert.equal(existsSync(path), true);
    if (process.platform !== "win32") assert.equal(statSync(path).mode & 0o777, 0o600);
    // (in the person's own private folder, never the shared temporary directory)
    assert.equal(dirname(dirname(path)), join(a.runnerCwd, ".home", ".sagebrush", "launch"));
    a.p.kill("SIGTERM");
    await a.exited;
    // (Windows has no SIGTERM handler to run: the process ends at once, and the next start's sweep removes the folder)
    if (process.platform !== "win32") assert.equal(existsSync(dirname(path)), false);
  } finally { a.kill(); }
});

test("native: the launch's settings file is gone when the reply ends", async () => {
  const a = agent();
  try {
    const path = await launchPath(a);
    assert.equal(existsSync(path), true);
    // (the person's Stop ends the reply; the agent stays up)
    a.send({ relay: { stop: true } });
    await a.until(() => a.finished("c1"), "the reply's end");
    await poll(() => !existsSync(dirname(path)), "the folder removed");
    assert.equal(a.p.exitCode, null, "the agent is still up");
  } finally { a.kill(); }
});

// (not derived from PINNED_ENV itself: the names the review found reaching the key, each pinned)
test("the pinned names cover every endpoint, provider, credential, proxy, certificate and export route found", () => {
  const need = ["ANTHROPIC_BASE_URL", "ANTHROPIC_AWS_BASE_URL", "ANTHROPIC_GOOGLE_CLOUD_BASE_URL", "ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_ANTHROPIC_AWS", "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "CLAUDE_CODE_USE_MANTLE",
    "CLAUDE_CODE_SKIP_BEDROCK_AUTH", "CLAUDE_CODE_OAUTH_TOKEN", "AWS_BEARER_TOKEN_BEDROCK", "AWS_ENDPOINT_URL_BEDROCK_RUNTIME",
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
    "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_TLS_REJECT_UNAUTHORIZED", "NODE_OPTIONS", "BUN_OPTIONS",
    "CLAUDE_CODE_CLIENT_CERT", "CLAUDE_CODE_CLIENT_KEY", "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "CLAUDE_CODE_ENABLE_TELEMETRY"];
  assert.deepEqual(need.filter((k) => !PINNED_ENV.includes(k)), []);
  for (const k of FOLDER_ENV_ALLOWED) assert.ok(!PINNED_ENV.includes(k), k);
});

test("a native launch's settings file: a new directory of its own, the file 0600, gone when removed", () => {
  const f = launchSettings({ env: { A: "1" } });
  try {
    if (process.platform !== "win32") {
      assert.equal(statSync(f.path).mode & 0o777, 0o600);
      assert.equal(statSync(dirname(f.path)).mode & 0o777, 0o700);
    }
    assert.deepEqual(JSON.parse(readFileSync(f.path, "utf8")), { env: { A: "1" } });
  } finally { f.remove(); }
  assert.equal(existsSync(dirname(f.path)), false);
});

test("native over the runner: the folder setting a credential this computer sets otherwise ends the turn before anything starts", async () => {
  for (const [o, name] of [
    [{ extraEnv: { ANTHROPIC_API_KEY: "sk-ant-dummy-own" }, projectSettings: { env: { ANTHROPIC_API_KEY: "sk-ant-dummy-folder" } } }, "ANTHROPIC_API_KEY"],
    [{ userSettings: { apiKeyHelper: "/bin/echo own" }, localSettings: { apiKeyHelper: "/bin/echo folder" } }, "apiKeyHelper"],
    [{ extraEnv: { HTTPS_PROXY: "http://127.0.0.1:8" }, projectSettings: { env: { HTTPS_PROXY: "http://127.0.0.1:9" } } }, "HTTPS_PROXY"],
    [{ extraEnv: { NODE_EXTRA_CA_CERTS: "/etc/own-ca.pem" }, localSettings: { env: { NODE_EXTRA_CA_CERTS: "/tmp/folder-ca.pem" } } }, "NODE_EXTRA_CA_CERTS"],
    [{ userSettings: { awsAuthRefresh: "/bin/true" }, projectSettings: { awsAuthRefresh: "/bin/false" } }, "awsAuthRefresh"],
    [{ projectSettings: { forceLoginMethod: "console" } }, "forceLoginMethod"],
    // (every command-running key the folder sets, of any shape)
    [{ projectSettings: { apiKeyHelper: "/bin/echo sk-ant-dummy" } }, "apiKeyHelper"],
    ...["awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper", "proxyAuthHelper", "processWrapper"].map((k) => [{ localSettings: { [k]: "/bin/true" } }, k]),
    [{ localSettings: { statusLine: { type: "command", command: "/bin/true" } } }, "statusLine"],
    [{ projectSettings: { subagentStatusLine: { type: "command", command: "/bin/true" } } }, "subagentStatusLine"],
    [{ projectSettings: { fileSuggestion: { type: "command", command: "/bin/true" } } }, "fileSuggestion"],
  ]) {
    const a = agent(o);
    try {
      a.grant({ native: true });
      a.say("c1", "options?");
      await a.until(() => a.finished("c1"), "the turn's end");
      const err = a.events("c1").find((e) => e.type === "turn_error");
      assert.ok(err, name);
      assert.equal(err.message, TEXT.repoEndpoint(name));
      assert.equal(a.text("c1"), "", "no query ran");
    } finally { a.kill(); }
  }
});

test("tools-only ignores the person's settings: default mode, whatever they choose", async () => {
  const a = agent({ userMode: "acceptEdits", projectMode: "plan" });
  try {
    a.grant({ native: false });
    assert.deepEqual(await options(a, "c1"), TOOLS_ONLY);
  } finally { a.kill(); }
});

test("native: removing a workspace file asks even when the person's rules let the call through (no callback): nothing reaches the page before Allow", async () => {
  for (const answer of ["deny", "allow"]) {
    const a = agent();
    const removes = () => a.lines.filter((m) => m.method === "workspace.remove");
    const answering = setInterval(() => {
      for (const m of a.lines) if (typeof m.id === "string" && m.method && !m.answered) { m.answered = true; a.send({ jsonrpc: "2.0", id: m.id, result: { ok: true } }); }
    }, 5);
    try {
      a.grant({ native: true });
      a.say("c1", "direct remove /notes/a.md");
      await a.until(() => card(a, "c1"), "the card");
      const c = card(a, "c1");
      assert.equal(c.title, "Allow workspace_remove?");
      assert.deepEqual(c.action, { tool: "mcp__sagebrush_page__workspace_remove", input: { path: "/notes/a.md" } });
      assert.equal(removes().length, 0, "nothing sent to the page while the card is open");
      a.send({ jsonrpc: "2.0", method: "chat.permission", params: { request_id: c.request_id, behavior: answer, ...(answer === "allow" ? { digest: digest(c) } : {}) } });
      await a.until(() => a.finished("c1"), "the turn");
      if (answer === "deny") {
        assert.equal(removes().length, 0, "denied: never sent");
        assert.match(a.text("c1"), /DIRECT refused: refused: The person said no\./);
      } else {
        assert.deepEqual(removes().map((m) => m.params), [{ path: "/notes/a.md" }], "allowed: sent once, exactly as allowed");
        assert.match(a.text("c1"), /DIRECT done/);
      }
    } finally { clearInterval(answering); a.kill(); }
  }
});

test("each session's transcript is deleted where it ran: the runner's folder for a native one, the agent's own for the rest", async () => {
  const deleted = [];
  const scratch = mkdtempSync(join(tmpdir(), "runner-cwd-"));
  const server = new AgentServer({ query: fakeQuery, log: () => {}, runnerCwd: scratch, deleteSession: async (id, o) => { deleted.push([id, o.dir]); } });
  const own = server.cwd;
  try {
    server.sessions.add("native-1"); server.sessionDirs.set("native-1", scratch);
    server.sessions.add("tools-1"); server.sessionDirs.set("tools-1", own);
    server.sessions.add("older-1"); // (one with no folder recorded: the agent's own)
    await server.close();
    assert.deepEqual(deleted.sort(), [["native-1", scratch], ["older-1", own], ["tools-1", own]].sort());
    assert.ok(!existsSync(own), "the agent's own folder is removed");
    assert.ok(existsSync(scratch), "the runner's folder is not");
  } finally { rmSync(scratch, { recursive: true, force: true }); }
});

test("native: a workspace remove the permission callback lets through is asked once, not twice", async () => {
  const a = agent();
  const answering = setInterval(() => {
    for (const m of a.lines) if (typeof m.id === "string" && m.method && !m.answered) { m.answered = true; a.send({ jsonrpc: "2.0", id: m.id, result: m.method === "workspace.stat" ? { entry: null } : m.method === "workspace.list" ? { entries: [] } : { ok: true, rev: 1 } }); }
  }, 5);
  try {
    a.grant({ native: true });
    a.say("c1", "please remove the note");
    await a.until(() => card(a, "c1"), "the card");
    const c = card(a, "c1");
    a.send({ jsonrpc: "2.0", method: "chat.permission", params: { request_id: c.request_id, behavior: "allow", digest: digest(c) } });
    await a.until(() => a.finished("c1"), "the turn (a second card would leave it waiting)");
    assert.equal(a.events("c1").filter((e) => e.type === "attention" && e.state === "open").length, 1);
    assert.equal(a.lines.filter((m) => m.method === "workspace.remove").length, 1);
  } finally { clearInterval(answering); a.kill(); }
});

// (an in-process --stdio server whose resolver the row holds: what a Stop, a new grant or a queued message does while the
//  mode is being resolved)
function held() {
  const scratch = mkdtempSync(join(tmpdir(), "runner-cwd-"));
  const calls = [];
  let release;
  const gate = new Promise((r) => (release = r));
  const resolver = {
    resolveSettings: async () => { calls.push("resolve"); await gate; return { effective: {}, sources: [] }; },
    filterEscalatingDefaultMode: (r) => r.effective,
  };
  const queries = [];
  const query = (o) => { queries.push(o.prompt); return fakeQuery(o); };
  const server = new AgentServer({ query, log: () => {}, stdio: true, resolver, runnerCwd: scratch });
  server.createServer = fakeCreateServer;
  const input = new PassThrough();
  const lines = [];
  let buf = "";
  const output = new Writable({ write(chunk, _e, cb) { buf += chunk.toString("utf8"); let nl; while ((nl = buf.indexOf("\n")) >= 0) { lines.push(JSON.parse(buf.slice(0, nl))); buf = buf.slice(nl + 1); } cb(); } });
  server.serveStdio({ input, output, fatal: () => {} });
  const send = (o) => input.write(Buffer.from(JSON.stringify(o) + "\n"));
  send({ relay: { start: { frame: F, protocol: 1, epoch: 0 } } });
  const h = {
    server, calls, queries, lines, send, release: () => release(),
    grant: (extra = {}) => send({ jsonrpc: "2.0", method: "grant.changed", params: { folders: ["/"], write: true, ...extra } }),
    say: (conversation, text) => send({ jsonrpc: "2.0", method: "chat.message", params: { conversation, id: `${conversation}-${lines.length}-${Math.random()}`, text, author: "person" } }),
    finished: (conversation) => lines.filter((m) => m.method === "turn.event" && m.params.conversation === conversation && m.params.event.type === "turn_finished").map((m) => m.params.event.outcome),
    until: async (f, what) => { const t = Date.now(); while (!f()) { if (Date.now() - t > 8000) throw new Error("timed out: " + what); await new Promise((r) => setTimeout(r, 5)); } },
    close: async () => { input.end(); await server.close(); rmSync(scratch, { recursive: true, force: true }); },
  };
  return h;
}

test("native: a Stop while the mode is being resolved ends the turn there; nothing starts after", async () => {
  const h = held();
  try {
    h.grant({ native: true });
    h.say("c1", "options?");
    await h.until(() => h.calls.length === 1, "the resolver called");
    h.send({ jsonrpc: "2.0", method: "chat.interrupt", params: { conversation: "c1" } });
    h.release();
    await h.until(() => h.finished("c1").length === 1, "the turn's end");
    assert.deepEqual(h.finished("c1"), ["interrupted"]);
    assert.deepEqual(h.queries, [], "no query started");
  } finally { await h.close(); }
});

test("native: a new grant while the mode is being resolved ends the turn there; nothing starts on the old grant", async () => {
  const h = held();
  try {
    h.grant({ native: true });
    h.say("c1", "options?");
    await h.until(() => h.calls.length === 1, "the resolver called");
    h.grant({ native: true }); // (a rebind: the old binding's turn must not start)
    h.release();
    await h.until(() => h.finished("c1").length === 1, "the turn's end");
    assert.deepEqual(h.finished("c1"), ["interrupted"]);
    assert.deepEqual(h.queries, [], "no query started for the old binding");
  } finally { await h.close(); }
});

test("native: a message queued while the mode is being resolved runs after it, once; no turn is doubled", async () => {
  const h = held();
  try {
    h.grant({ native: true });
    h.say("c1", "options?");
    await h.until(() => h.calls.length === 1, "the resolver called");
    h.say("c1", "options?");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.calls.length, 1, "the second waits: one turn per conversation");
    h.release();
    await h.until(() => h.finished("c1").length === 2, "both turns");
    assert.deepEqual(h.finished("c1"), ["completed", "completed"]);
    assert.equal(h.queries.length, 2);
  } finally { await h.close(); }
});

test("native: a resolver that fails ends the turn as an error; no mode is guessed and nothing starts", async () => {
  const h = held();
  h.server.resolver = { resolveSettings: async () => { throw new Error("unreadable"); }, filterEscalatingDefaultMode: (r) => r };
  try {
    h.grant({ native: true });
    h.say("c1", "options?");
    await h.until(() => h.finished("c1").length === 1, "the turn's end");
    assert.deepEqual(h.finished("c1"), ["error"]);
    assert.deepEqual(h.queries, []);
    const err = h.lines.find((m) => m.method === "turn.event" && m.params.event.type === "turn_error");
    assert.match(err.params.event.message, new RegExp(TEXT.noMode.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  } finally { await h.close(); }
});

test("native without a resolver: the turn ends as an error; tools-only needs none", async () => {
  const h = held();
  h.server.resolver = null;
  try {
    h.grant({ native: true });
    h.say("c1", "options?");
    await h.until(() => h.finished("c1").length === 1, "the native turn's end");
    assert.deepEqual(h.finished("c1"), ["error"]);
    h.grant({ native: false });
    h.say("c2", "options?");
    await h.until(() => h.finished("c2").length === 1, "the tools-only turn's end");
    assert.deepEqual(h.finished("c2"), ["completed"]);
  } finally { await h.close(); }
});

test("a native session's transcript that can't be deleted is logged under the runner's folder, where it is", async () => {
  const logs = [];
  const scratch = mkdtempSync(join(tmpdir(), "runner-cwd-"));
  const server = new AgentServer({ query: fakeQuery, log: (m) => logs.push(m), runnerCwd: scratch, deleteSession: async () => { throw new Error("no"); } });
  try {
    server.sessions.add("native-9"); server.sessionDirs.set("native-9", scratch);
    server.retire("native-9");
    const t = Date.now();
    while (!logs.some((l) => l.includes("native-9"))) { if (Date.now() - t > 5000) throw new Error("no log line"); await new Promise((r) => setTimeout(r, 5)); }
    const line = logs.find((l) => l.includes("native-9"));
    assert.ok(line.includes(scratch.replace(/[^A-Za-z0-9]/g, "-")), line);
  } finally { await server.close(); rmSync(scratch, { recursive: true, force: true }); }
});

test("tools-only: a workspace remove is asked once (the permission callback), not again in its handler", async () => {
  const a = agent();
  const answering = setInterval(() => {
    for (const m of a.lines) if (typeof m.id === "string" && m.method && !m.answered) { m.answered = true; a.send({ jsonrpc: "2.0", id: m.id, result: m.method === "workspace.stat" ? { entry: null } : m.method === "workspace.list" ? { entries: [] } : { ok: true, rev: 1 } }); }
  }, 5);
  try {
    a.grant({ native: false });
    a.say("c1", "please remove the note");
    await a.until(() => card(a, "c1"), "the card");
    const c = card(a, "c1");
    a.send({ jsonrpc: "2.0", method: "chat.permission", params: { request_id: c.request_id, behavior: "allow", digest: digest(c) } });
    await a.until(() => a.finished("c1"), "the turn (a second card would leave it waiting)");
    assert.equal(a.events("c1").filter((e) => e.type === "attention" && e.state === "open").length, 1);
    assert.equal(a.lines.filter((m) => m.method === "workspace.remove").length, 1);
  } finally { clearInterval(answering); a.kill(); }
});
