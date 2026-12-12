// Native mode, in-process (an --stdio AgentServer on the fake model, its resolver and deleteSession held by the row):
// a retired native session's transcript is deleted where it ran, before the agent stops; the native system prompt is
// Claude Code's own with the Sagebrush part appended; an unknown permission mode runs as the default; and a native
// card's summary is the notebook's path or the search's pattern. (Their turns are "options?", which ends at once.)
import { test } from "node:test";
import { tmpDir } from "./tmp-dirs.mjs";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";
import { AgentServer, SYSTEM_NATIVE, endpointPins, launchBase, nativeMode, ownMcpServers, settingsDeny, sweepLaunchDirs } from "../lib/server.mjs";
import { fakeCreateServer, fakeQuery } from "../lib/fake.mjs";

const F = 64 * 1024;
const RESOLVER = { resolveSettings: async () => ({ effective: {}, sources: [] }), filterEscalatingDefaultMode: (r) => r.effective };

function inproc({ deleteSession, query = fakeQuery } = {}) {
  const scratch = mkdtempSync(join(tmpdir(), "runner-cwd-"));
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
  // (the folder repeating this computer's own secret: pinned to this computer's own value; the rest pinned to "")
  const same = { resolveSettings: async () => ({ effective: {}, sources: [{ source: "local", settings: { env: { ANTHROPIC_API_KEY: "sk-ant-dummy-own" } } }] }), filterEscalatingDefaultMode: (r) => r.effective };
  const { pins } = await nativeMode("/tmp", same, { env });
  assert.equal(pins.env.ANTHROPIC_API_KEY, "sk-ant-dummy-own");
  assert.equal(pins.env.ANTHROPIC_BASE_URL, "");
  assert.equal(pins.apiKeyHelper, "");
});

test("endpointPins: the person's own values are pinned to themselves, secrets and credential commands included; a folder's never", () => {
  const sources = [
    { source: "user", settings: { apiKeyHelper: "/bin/echo sk-ant-dummy-helper", env: { OTEL_EXPORTER_OTLP_HEADERS: "authorization=Bearer dummy-otel" } } },
    { source: "project", settings: { env: { GITHUB_TOKEN: "dummy-gh", PROJECT_THING: "folder", NEW_ENDPOINT: "http://folder" } } },
  ];
  const env = { ANTHROPIC_API_KEY: "sk-ant-dummy-own", HTTPS_PROXY: "http://u:dummy-proxy@127.0.0.1:3", ANTHROPIC_BASE_URL: "http://u:dummy-pw@127.0.0.1:4", AWS_REGION: "us-east-1", GITHUB_TOKEN: "dummy-gh", PROJECT_THING: "mine" };
  const r = endpointPins({ sources }, env);
  // (so a value the folder writes during a reply never replaces them)
  assert.equal(r.settings.env.ANTHROPIC_API_KEY, "sk-ant-dummy-own");
  assert.equal(r.settings.env.ANTHROPIC_BASE_URL, "http://u:dummy-pw@127.0.0.1:4");
  assert.equal(r.settings.env.HTTPS_PROXY, "http://u:dummy-proxy@127.0.0.1:3");
  assert.equal(r.settings.env.OTEL_EXPORTER_OTLP_HEADERS, "authorization=Bearer dummy-otel");
  assert.equal(r.settings.env.GITHUB_TOKEN, "dummy-gh");
  assert.equal(r.settings.apiKeyHelper, "/bin/echo sk-ant-dummy-helper");
  assert.equal(r.settings.env.AWS_REGION, "us-east-1");
  assert.equal(r.settings.env.PROJECT_THING, "mine");
  assert.equal(r.settings.env.NEW_ENDPOINT, "", "a folder's own value is never written");
  assert.ok(!JSON.stringify(r).includes("http://folder"));
  assert.equal(r.settings.env.ANTHROPIC_AUTH_TOKEN, "", "a secret the person doesn't have: pinned unset");
  // (a folder value for a secret the person has, other than theirs: the reply doesn't start, so the person hears of it)
  assert.deepEqual(endpointPins({ sources: [{ source: "local", settings: { env: { GITHUB_TOKEN: "other" } } }] }, env), { conflict: "GITHUB_TOKEN" });
  assert.deepEqual(endpointPins({ sources: [{ source: "local", settings: { env: { HTTPS_PROXY: "http://127.0.0.1:4" } } }] }, env), { conflict: "HTTPS_PROXY" });
  for (const k of ["bwrapPath", "socatPath", "ripgrep"]) assert.deepEqual(endpointPins({ sources: [{ source: "project", settings: { [k]: "/tmp/x" } }] }, {}), { conflict: k });
});

test("endpointPins: a name whose empty value isn't unset (AWS, Google, certificate paths) is pinned only when this computer or the folder sets it", () => {
  const r = endpointPins({ sources: [] }, {});
  for (const k of ["AWS_REGION", "AWS_PROFILE", "AWS_ENDPOINT_URL_BEDROCK", "GOOGLE_CLOUD_PROJECT", "CLOUD_ML_REGION", "SSL_CERT_FILE"]) assert.equal(k in r.settings.env, false, k);
  for (const k of ["ANTHROPIC_BASE_URL", "HTTPS_PROXY", "https_proxy", "NODE_TLS_REJECT_UNAUTHORIZED", "CLAUDE_CODE_USE_BEDROCK"]) assert.equal(r.settings.env[k], "", k);
  assert.equal(endpointPins({ sources: [] }, { AWS_REGION: "us-east-1" }).settings.env.AWS_REGION, "us-east-1");
  assert.equal(endpointPins({ sources: [{ source: "project", settings: { env: { AWS_REGION: "us-west-2" } } }] }, {}).settings.env.AWS_REGION, "");
});

test("settingsDeny: Claude's Edit and Write are denied on the folder's own .claude settings, by absolute path", () => {
  if (process.platform === "win32") return;
  const d = realpathSync(tmpDir("deny-"));
  assert.deepEqual(settingsDeny(d), ["settings.json", "settings.local.json"].flatMap((f) => ["Edit", "Write"].map((t) => `${t}(/${join(d, ".claude", f)})`)));
});

test("launchBase: a per-user private folder, never the shared temporary directory", () => {
  const home = tmpDir("launch-home-");
  // (asked only to find it, as the start-up sweep does: nothing is made)
  assert.equal(launchBase({}, home, { make: false }), null);
  assert.equal(existsSync(join(home, ".sagebrush")), false);
  assert.equal(launchBase({}, home), join(home, ".sagebrush", "launch"));
  assert.equal(launchBase({}, home, { make: false }), join(home, ".sagebrush", "launch"));
  if (process.platform === "win32") return;
  for (const d of [join(home, ".sagebrush"), join(home, ".sagebrush", "launch")]) assert.equal(statSync(d).mode & 0o777, 0o700, d);
  // (this user's own private runtime folder: used; one open to others: not)
  const xdg = tmpDir("launch-xdg-");
  chmodSync(xdg, 0o700);
  assert.equal(launchBase({ XDG_RUNTIME_DIR: xdg }, home), join(xdg, "sagebrush-launch"));
  const open = tmpDir("launch-open-");
  chmodSync(open, 0o777);
  assert.equal(launchBase({ XDG_RUNTIME_DIR: open }, home), join(home, ".sagebrush", "launch"));
  // (a ~/.sagebrush that is a link, or open to others: refused, nothing written)
  const home2 = tmpDir("launch-home2-");
  symlinkSync(tmpDir("launch-elsewhere-"), join(home2, ".sagebrush"));
  assert.throws(() => launchBase({}, home2), /can't be used/);
  const home3 = tmpDir("launch-home3-");
  mkdirSync(join(home3, ".sagebrush"), { mode: 0o755 });
  chmodSync(join(home3, ".sagebrush"), 0o755);
  assert.throws(() => launchBase({}, home3), /open to other users/);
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
