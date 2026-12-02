// The user-mode host's agent CLIs (user-clis.mjs): the runtime an agent gets (runtimes.json over the grant's client),
// each CLI's argv, and codex and opencode behind the claude path's interface, against fakes of their JSON output
// (test/fixtures/host-user/fake-codex.mjs, fake-opencode.mjs): a reply, the turn's end, the session resumed by the next
// turn, the model passed, a CLI's own failure noted (cli_error) and the turn still ended, a message arriving mid-turn
// waiting for the next turn, and Stop (SIGINT) ending a hung turn. Then the whole user-mode path with each.
import assert from "node:assert/strict";
import fs, { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "./host-linux-only.mjs";
import { newId } from "../lib/fleet/index.mjs";
import { argvOf, runtimeOf, validRuntime } from "../lib/fleet/host/user-clis.mjs";
import { Procs, TurnHost, TurnMarks, groupCounts, sendLocal } from "../lib/fleet/host/user-turns.mjs";
import { runUserHost } from "./fixtures/host-user/fixture-fleet.mjs";

const fake = (n) => fileURLToPath(new URL(`./fixtures/host-user/fake-${n}.mjs`, import.meta.url));
const FAKES = { claude: fake("claude"), codex: fake("codex"), opencode: fake("opencode") };
const until = async (f, ms = 10_000) => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => { setTimeout(r, 20); }); } };
const spawnFake = (env = {}) => (bin, argv, o) => spawn(process.execPath, [FAKES[bin], ...argv], { ...o, env: { ...process.env, ...env } });

function setup({ env, clock } = {}) {
  const s = mkdtempSync(join(tmpdir(), "sb-user-clis-"));
  const procs = new Procs(join(s, "run"));
  const marks = new TurnMarks(join(s, "turns"));
  const homeOf = (a) => { const h = join(s, "agents", a, "home"); fs.mkdirSync(h, { recursive: true }); return h; };
  const turns = new TurnHost({ stateDir: s, procs, marks, homeOf, spawnFn: spawnFake(env), ...(clock ? { clock } : {}) });
  const replies = (a) => { try { return readFileSync(join(s, "agents", a, "replies.jsonl"), "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)); } catch { return []; } };
  return { s, procs, marks, turns, replies };
}

test("the runtime: the agent's own entry, else runtimes.json's default, else the grant's client; anything not a runtime refuses (null)", () => {
  const s = mkdtempSync(join(tmpdir(), "sb-user-rt-"));
  const A = newId(), B = newId();
  assert.deepEqual(runtimeOf(s, A, "codex"), { cli: "codex", model: null, args: [] }, "no file: the grant's client");
  writeFileSync(join(s, "runtimes.json"), JSON.stringify({ default: { cli: "opencode", model: "ollama/qwen2.5:3b" }, [A]: { cli: "claude", model: "claude-sonnet-5-5", args: ["--permission-mode", "acceptEdits"] } }));
  assert.deepEqual(runtimeOf(s, A, "codex"), { cli: "claude", model: "claude-sonnet-5-5", args: ["--permission-mode", "acceptEdits"] });
  assert.deepEqual(runtimeOf(s, B, "claude"), { cli: "opencode", model: "ollama/qwen2.5:3b", args: [] });
  for (const bad of [{ cli: "gemini" }, { cli: "codex", model: "a b" }, { cli: "codex", extra: 1 }, { cli: "codex", args: [1] }, null, []]) assert.equal(validRuntime(bad), null, JSON.stringify(bad));
  writeFileSync(join(s, "runtimes.json"), JSON.stringify({ "not-an-id": { cli: "codex" } }));
  assert.equal(runtimeOf(s, A, "claude"), null, "a key that's neither an agent id nor default");
  writeFileSync(join(s, "runtimes.json"), "{");
  assert.equal(runtimeOf(s, A, "claude"), null, "a file that isn't JSON");
  assert.equal(runtimeOf(s, A, "gemini"), null, "a grant client no CLI serves");
});

test("argv: each CLI's non-interactive JSON mode, its model flag, its resume", () => {
  const r = (cli, model = null, args = []) => ({ cli, model, args });
  assert.deepEqual(argvOf(r("claude", "m1"), "S"), ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose", "--model", "m1", "--resume", "S"]);
  assert.deepEqual(argvOf(r("codex"), null), ["exec", "--json", "--skip-git-repo-check", "-"]);
  assert.deepEqual(argvOf(r("codex", "gpt-x", ["--oss"]), "T"), ["exec", "resume", "--json", "--skip-git-repo-check", "-m", "gpt-x", "--oss", "T", "-"]);
  assert.deepEqual(argvOf(r("opencode", "ollama/q"), "ses_1"), ["run", "--format", "json", "-m", "ollama/q", "--session", "ses_1"]);
});

for (const cli of ["codex", "opencode"]) {
  test(`${cli}: a message wakes a turn (the prompt on stdin), the reply recorded, the turn ended, its group gone; the next turn resumes the session with the model passed`, async () => {
    let t = 0;
    const clock = { mono: () => t, utcMs: () => Date.now() };
    const h = setup({ clock });
    const A = newId();
    const runtime = { cli, model: cli === "codex" ? "gpt-test" : "ollama/qwen2.5:3b", args: [] };
    h.turns.activate(A, runtime);
    sendLocal(h.s, A, "first");
    h.turns.poll();
    await until(() => h.replies(A).some((r) => r.type === "turn_ended"));
    const r1 = h.replies(A).find((r) => r.type === "reply").text;
    assert.match(r1, /^echo: first \((thread|session) \S+, resumed false, args .*\)$/);
    assert.ok(r1.includes(runtime.model), "the model passed");
    const sid = h.marks.session(A);
    assert.ok(sid && r1.includes(sid), "the session recorded");
    await until(() => h.procs.of(A).length === 0);
    t += 60_000; // (past the wake spacing)
    sendLocal(h.s, A, "second");
    h.turns.poll();
    await until(() => h.replies(A).filter((r) => r.type === "turn_ended").length === 2);
    const r2 = h.replies(A).filter((r) => r.type === "reply")[1].text;
    assert.match(r2, new RegExp(`^echo: second \\((thread|session) ${sid}, resumed true`));
    assert.match(readFileSync(join(h.s, "agents", A, "home", ".frames"), "utf8"), /\[sagebrush message\]\nkind: "human"/, "the frame, on stdin");
  });

  test(`${cli}: a CLI's own failure is noted (cli_error) and the turn still ends; the message isn't redelivered`, async () => {
    const h = setup({ env: cli === "codex" ? { FAKE_CODEX_MODE: "fail" } : { FAKE_OPENCODE_MODE: "error" } });
    const A = newId();
    h.turns.activate(A, { cli, model: null, args: [] });
    sendLocal(h.s, A, "x");
    h.turns.poll();
    await until(() => h.replies(A).some((r) => r.type === "turn_ended"));
    const errs = h.replies(A).filter((r) => r.type === "cli_error");
    assert.ok(errs.length >= 1 && errs.every((e) => e.cli === cli), JSON.stringify(h.replies(A)));
    assert.match(errs.map((e) => e.message).join(" "), cli === "codex" ? /model unavailable/ : /no such model/);
  });
}

test("codex: a message arriving during a turn waits for the next turn (one prompt per turn: the runner's EPIPE path); Stop ends a hung turn by SIGINT", async () => {
  let t = 0;
  const clock = { mono: () => t, utcMs: () => Date.now() };
  const h = setup({ env: { FAKE_CODEX_MODE: "hang" }, clock });
  const A = newId();
  h.turns.activate(A, { cli: "codex", model: null, args: [] });
  sendLocal(h.s, A, "one");
  h.turns.poll();
  await until(() => h.procs.of(A).length === 1);
  sendLocal(h.s, A, "two");
  h.turns.poll();
  await new Promise((r) => { setTimeout(r, 200); });
  assert.equal(readFileSync(join(h.s, "agents", A, "home", ".frames"), "utf8").split("[sagebrush message]").length - 1, 1, "only the first message in this turn");
  const [g] = h.procs.of(A);
  h.turns.pause(A);
  t += 11_000;
  h.turns.poll();
  await until(() => h.replies(A).some((r) => r.type === "turn_failed"));
  assert.equal(groupCounts([g.pgid]).get(g.pgid), 0);
});

for (const [cli, client, runtime] of [["codex", "codex", null], ["opencode", "claude", { cli: "opencode", model: "ollama/qwen2.5:3b" }]]) {
  test(`the whole user-mode path with ${cli}: pair, run, a grant, the person's message answered, the drain`, async () => {
    const s = mkdtempSync(join(tmpdir(), `sb-user-${cli}-`));
    const r = await runUserHost({ s, client, runtime, message: `hello ${cli}`, spawnFn: spawnFake() });
    assert.deepEqual(r.paired, { v: 1, paired: true });
    assert.match(r.replies.find((x) => x.type === "reply").text, new RegExp(`^echo: hello ${cli} `));
    assert.equal(r.code, 0);
    assert.equal(r.left, 0);
  });
}

test("codex without system CA certificates: its start is refused with the plain hint (recorded for the person); its own 'workspace routing discovery failed' becomes that hint; with a bundle (SSL_CERT_FILE) it's found", async () => {
  const { CA_HINT, hasCaBundle, normalize } = await import("../lib/fleet/host/user-clis.mjs");
  const { userEffects, UserAgents } = await import("../lib/fleet/host/user-mode.mjs");
  const s = mkdtempSync(join(tmpdir(), "sb-user-ca-"));
  const A = newId();
  const agents = new UserAgents(join(s, "run"));
  agents.set(A, { config: { agent: A, client: "codex" } });
  const fx = userEffects({ store: null, agents, procs: new Procs(join(s, "run")), turns: { activate() { throw new Error("never"); }, active: () => false }, fenceDir: join(s, "fence"), s, caCheck: () => false });
  await assert.rejects(fx.start(A, 1000), (e) => e.code === "preflight_missing" && e.message === CA_HINT);
  assert.deepEqual(readFileSync(join(s, "agents", A, "replies.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)).map(({ type, cli, message }) => ({ type, cli, message })),
    [{ type: "cli_error", cli: "codex", message: CA_HINT }]);
  const notes = [], seen = {};
  const ev = normalize("codex", { type: "error", message: "Reconnecting... 2/5 (workspace routing discovery failed)" }, { note: (m) => notes.push(m), seen, caMissing: true });
  normalize("codex", { type: "error", message: "Reconnecting... 3/5 (workspace routing discovery failed)" }, { note: (m) => notes.push(m), seen, caMissing: true });
  assert.deepEqual([ev, notes], [{ type: "stream_event" }, [CA_HINT]], "the hint, once");
  const bundle = join(s, "ca.pem");
  writeFileSync(bundle, "-----BEGIN CERTIFICATE-----\n");
  assert.equal(hasCaBundle({ SSL_CERT_FILE: bundle }, { statSync: (p) => (p === bundle ? fs.statSync(p) : (() => { throw new Error("none"); })()) }), true);
  assert.equal(hasCaBundle({}, { statSync: () => { throw new Error("none"); } }), false, "no bundle anywhere");
});

test("codex and opencode: a CLI that can't be started (no such binary) acks nothing: the message stays in the inbox", async () => {
  const { readInbox } = await import("../lib/fleet/host/user-turns.mjs");
  for (const cli of ["codex", "opencode"]) {
    const s = mkdtempSync(join(tmpdir(), "sb-user-clis-nobin-"));
    const turns = new TurnHost({ stateDir: s, procs: new Procs(join(s, "run")), marks: new TurnMarks(join(s, "turns")), bins: { [cli]: join(s, `no-such-${cli}`) },
      homeOf: (a) => { const h = join(s, "agents", a, "home"); fs.mkdirSync(h, { recursive: true }); return h; } });
    const A = newId();
    turns.activate(A, { cli, model: null, args: [] });
    const seq = sendLocal(s, A, "hello");
    turns.poll();
    await new Promise((r) => { setTimeout(r, 300); });
    turns.poll();
    assert.deepEqual(readInbox(s, A).map((m) => m.seq), [seq], `${cli}: still queued`);
    await turns.drain(1000);
  }
});
