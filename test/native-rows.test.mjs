// Native mode, in-process (an --stdio AgentServer on the fake model, its resolver and deleteSession held by the row):
// a retired native session's transcript is deleted where it ran, before the agent stops; the native system prompt is
// Claude Code's own with the Sagebrush part appended; an unknown permission mode runs as the default; and a native
// card's summary is the notebook's path or the search's pattern. (Their turns are "options?", which ends at once.)
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";
import { AgentServer, SYSTEM_NATIVE, endpointPins, nativeMode, ownMcpServers, sweepLaunchDirs } from "../lib/server.mjs";
import { fakeCreateServer, fakeQuery } from "../lib/fake.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const F = 64 * 1024;
const RESOLVER = { resolveSettings: async () => ({ effective: {}, sources: [] }), filterEscalatingDefaultMode: (r) => r.effective };

function inproc({ deleteSession, query = fakeQuery } = {}) {
  const scratch = tmpDir("runner-cwd-");
  const server = new AgentServer({ query, log: () => {}, stdio: true, resolver: RESOLVER, runnerCwd: scratch, deleteSession });
  server.createServer = fakeCreateServer;
  const input = new PassThrough();
  const lines = [];
  let buf = "";
  const output = new Writable({ write(chunk, _e, cb) { buf += chunk.toString("utf8"); let nl; while ((nl = buf.indexOf("\n")) >= 0) { lines.push(JSON.parse(buf.slice(0, nl))); buf = buf.slice(nl + 1); } cb(); } });
  server.serveStdio({ input, output, fatal: () => {} });
  const send = (o) => input.write(Buffer.from(JSON.stringify(o) + "\n"));
  send({ relay: { start: { frame: F, protocol: 1, epoch: 0 } } });
  let n = 0;
  return {
    server, scratch, lines,
    grant: (extra = {}) => send({ jsonrpc: "2.0", method: "grant.changed", params: { folders: ["/"], write: true, ...extra } }),
    say: (conversation, text) => send({ jsonrpc: "2.0", method: "chat.message", params: { conversation, id: `${conversation}-${n++}`, text, author: "person" } }),
    finished: (conversation) => lines.filter((m) => m.method === "turn.event" && m.params.conversation === conversation && m.params.event.type === "turn_finished").length,
    until: async (f, what) => { const t = Date.now(); while (!f()) { if (Date.now() - t > 8000) throw new Error("timed out: " + what); await new Promise((r) => setTimeout(r, 5)); } },
    close: async () => { input.end(); await server.close(); rmSync(scratch, { recursive: true, force: true }); },
  };
}

test("a native session replaced when the mode changes is deleted where it ran (the runner's folder), before the agent stops", { timeout: 20000 }, async () => {
  const deleted = [];
  const h = inproc({ deleteSession: async (id, o) => { deleted.push([id, o.dir]); } });
  try {
    h.grant({ native: true });
    h.say("c1", "options?");
    await h.until(() => h.finished("c1") === 1, "the native turn");
    const [native] = [...h.server.sessions];
    assert.ok(native, "a native session");
    assert.equal(h.server.dirOf(native), h.scratch);
    h.grant({ native: false });
    h.say("c1", "options?");
    await h.until(() => h.finished("c1") === 2, "the tools-only turn");
    await h.until(() => deleted.length >= 1, "the replaced session's deletion");
    assert.deepEqual(deleted[0], [native, h.scratch], "deleted in the runner's folder, not the agent's own");
  } finally { await h.close(); }
});

test("native: the system prompt is Claude Code's own, with the Sagebrush part appended", { timeout: 20000 }, async () => {
  const seen = [];
  const h = inproc({ query: (o) => { seen.push(o.options); return fakeQuery(o); } });
  try {
    h.grant({ native: true });
    h.say("c1", "options?");
    await h.until(() => h.finished("c1") === 1, "the turn");
    assert.deepEqual(seen[0].systemPrompt, { type: "preset", preset: "claude_code", append: SYSTEM_NATIVE });
  } finally { await h.close(); }
});

test("nativeMode: a defaultMode that isn't one of the modes runs as the default", async () => {
  for (const mode of ["weird", "Default", "", 7, null]) {
    const resolver = { resolveSettings: async () => ({ permissions: { defaultMode: mode } }), filterEscalatingDefaultMode: (r) => r };
    assert.deepEqual(await nativeMode("/tmp", resolver, { pin: false }), { mode: "default", bypass: false, rules: { allow: [], ask: [], deny: [] } }, JSON.stringify(mode));
  }
  const plan = { resolveSettings: async () => ({ permissions: { defaultMode: "plan" } }), filterEscalatingDefaultMode: (r) => r };
  assert.deepEqual(await nativeMode("/tmp", plan, { pin: false }), { mode: "plan", bypass: false, rules: { allow: [], ask: [], deny: [] } }, "a mode that is one is kept");
});

test("nativeMode: the endpoint pins only where the launch loads the folder's settings (SDK mode); CLI mode's closed launch loads none, so a folder's credential setting refuses nothing there", async () => {
  const sources = [{ source: "user", settings: {} }, { source: "project", settings: { env: { ANTHROPIC_API_KEY: "sk-ant-dummy-folder" } } }];
  const resolver = { resolveSettings: async () => ({ effective: {}, sources }), filterEscalatingDefaultMode: (r) => r.effective };
  const env = { ANTHROPIC_API_KEY: "sk-ant-dummy-own" };
  await assert.rejects(nativeMode("/tmp", resolver, { env }), (e) => e.code === "repo_endpoint" && /ANTHROPIC_API_KEY/.test(e.message));
  assert.deepEqual(await nativeMode("/tmp", resolver, { pin: false, env }), { mode: "default", bypass: false, rules: { allow: [], ask: [], deny: [] } });
  // (the folder repeating this computer's own secret: left to this computer's environment, never written into the
  //  launch's settings; the rest pinned to "")
  const same = { resolveSettings: async () => ({ effective: {}, sources: [{ source: "local", settings: { env: { ANTHROPIC_API_KEY: "sk-ant-dummy-own" } } }] }), filterEscalatingDefaultMode: (r) => r.effective };
  const { pins } = await nativeMode("/tmp", same, { env });
  assert.equal("ANTHROPIC_API_KEY" in pins.env, false);
  assert.ok(!JSON.stringify(pins).includes("sk-ant-dummy-own"));
  assert.equal(pins.env.ANTHROPIC_BASE_URL, "");
  assert.equal(pins.apiKeyHelper, "");
});

test("endpointPins: no secret of the person's own is ever in the launch's settings; non-secrets are pinned to their own values", () => {
  const sources = [
    { source: "user", settings: { apiKeyHelper: "/bin/echo sk-ant-dummy-helper", env: { OTEL_EXPORTER_OTLP_HEADERS: "authorization=Bearer dummy-otel" } } },
    { source: "project", settings: { env: { GITHUB_TOKEN: "dummy-gh", DB_URL: "postgres://u:dummy-pw@db/x", PROJECT_THING: "folder" } } },
  ];
  const env = { ANTHROPIC_API_KEY: "sk-ant-dummy-own", AWS_SECRET_ACCESS_KEY: "dummy-aws", HTTPS_PROXY: "http://u:dummy-proxy@127.0.0.1:3", AWS_REGION: "us-east-1",
    GITHUB_TOKEN: "dummy-gh", DB_URL: "postgres://u:dummy-pw@db/x", PROJECT_THING: "mine" };
  const r = endpointPins({ sources }, env);
  const text = JSON.stringify(r);
  for (const secret of ["sk-ant-dummy", "dummy-otel", "dummy-aws", "dummy-proxy", "dummy-gh", "dummy-pw"]) assert.ok(!text.includes(secret), secret);
  assert.equal(r.settings.env.AWS_REGION, "us-east-1");
  assert.equal(r.settings.env.PROJECT_THING, "mine");
  assert.equal(r.settings.env.ANTHROPIC_AUTH_TOKEN, "", "a secret the person doesn't have: pinned unset");
  assert.equal("apiKeyHelper" in r.settings, false, "the person's own helper stays theirs");
  // (a folder value for a secret the person has, other than theirs: the reply doesn't start)
  assert.deepEqual(endpointPins({ sources: [{ source: "local", settings: { env: { GITHUB_TOKEN: "other" } } }] }, env), { conflict: "GITHUB_TOKEN" });
  assert.deepEqual(endpointPins({ sources: [{ source: "local", settings: { env: { HTTPS_PROXY: "http://127.0.0.1:4" } } }] }, env), { conflict: "HTTPS_PROXY" });
});

test("ownMcpServers: the person's own (~/.claude.json, user scope and this folder's local scope), never the folder's .mcp.json", () => {
  const home = tmpDir("own-mcp-"), dir = join(home, "work");
  mkdirSync(dir);
  writeFileSync(join(dir, ".mcp.json"), JSON.stringify({ mcpServers: { folder: { command: "/bin/false" } } }));
  writeFileSync(join(home, ".claude.json"), JSON.stringify({ mcpServers: { mine: { command: "/bin/true" }, both: { command: "user" } }, projects: { [dir]: { mcpServers: { local: { command: "/bin/true" }, both: { command: "local" } } }, "/elsewhere": { mcpServers: { other: { command: "x" } } } } }));
  const r = ownMcpServers(dir, { CLAUDE_CONFIG_DIR: home });
  assert.deepEqual(Object.keys(r.servers).sort(), ["both", "local", "mine"]);
  assert.equal(r.servers.both.command, "local");
  assert.deepEqual(ownMcpServers(dir, { CLAUDE_CONFIG_DIR: join(home, "none") }), { servers: {} });
  writeFileSync(join(home, ".claude.json"), "not json");
  assert.deepEqual(ownMcpServers(dir, { CLAUDE_CONFIG_DIR: home }), { servers: {} });
});

test("sweepLaunchDirs: only this user's sb-launch-<pid>- folders of a process that isn't running, untouched for a minute", () => {
  const base = tmpDir("sweep-");
  const mk = (name) => { mkdirSync(join(base, name)); writeFileSync(join(base, name, "settings.json"), "{}"); return join(base, name); };
  const dead = mk("sb-launch-999999-aaaaaa"), live = mk("sb-launch-1234-bbbbbb"), mine = mk(`sb-launch-${process.pid}-cccccc`), young = mk("sb-launch-999998-dddddd"), other = mk("sb-launch-x-eeeeee"), old = mk("sb-launch-ffffff");
  const target = mk("elsewhere");
  if (process.platform !== "win32") symlinkSync(target, join(base, "sb-launch-999997-gggggg"));
  const past = new Date(Date.now() - 120_000);
  for (const d of [dead, live, mine, other, old, target]) utimesSync(d, past, past);
  const n = sweepLaunchDirs(base, { alive: (pid) => pid === 1234 });
  assert.equal(n, 1);
  assert.equal(existsSync(dead), false);
  for (const d of [live, mine, young, other, old, target]) assert.equal(existsSync(d), true, d);
  if (process.platform !== "win32") assert.equal(existsSync(join(base, "sb-launch-999997-gggggg")), true, "a link is left alone");
});

test("native: a card's summary is the notebook's path (NotebookEdit) or the pattern (Grep, Glob)", { timeout: 20000 }, async () => {
  const h = inproc();
  try {
    h.grant({ native: true });
    await h.until(() => h.server.binding?.grant, "the grant");
    for (const [tool, input, want] of [
      ["NotebookEdit", { notebook_path: "/home/user/n.ipynb", new_source: "x = 1" }, "/home/user/n.ipynb"],
      ["Grep", { pattern: "TODO" }, "TODO"],
      ["Glob", { pattern: "**/*.py" }, "**/*.py"],
    ]) {
      const cards = [];
      const answer = h.server.askPerson(h.server.binding, (d) => cards.push(...d), tool, input, {}, "c1", true);
      assert.equal(cards[0]?.summary, want, tool);
      h.server.permissions.get(cards[0].request_id).done(false);
      assert.equal((await answer).behavior, "deny");
    }
  } finally { await h.close(); }
});
