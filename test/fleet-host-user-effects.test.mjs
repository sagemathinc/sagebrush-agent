// The user-mode effects (user-mode.mjs userEffects) under the real executor (executor.mjs Supervisor) and HostStore:
// a grant listing a claude agent applies with no systemd and no root, the agent active and acknowledged as restarted;
// a message to it gets a reply from its turn (the fake CLI); a grant without it stops it, its turns' groups proven
// empty; an agent whose runtime isn't valid (runtimes.json) fails its start preflight_missing, and a codex agent
// starts; a fence keeps an agent from starting;
// a masked agent refuses its start; containment kills every recorded group and raises no fence.
import assert from "node:assert/strict";
import fs, { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "./host-linux-only.mjs";
import { FleetError, newId, sha256b64 } from "../lib/fleet/index.mjs";
import { Supervisor } from "../lib/fleet/host/executor.mjs";
import { HostStore } from "../lib/fleet/host/host-store.mjs";
import { raiseFence } from "../lib/fleet/host/fence.mjs";
import { Procs, reactivateAgents, TurnHost, TurnMarks, UserAgents, sendLocal, userContainSys, userEffects } from "../lib/fleet/host/user-mode.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const FAKE = fileURLToPath(new URL("./fixtures/host-user/fake-claude.mjs", import.meta.url));
const until = async (f, ms = 10_000) => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => { setTimeout(r, 20); }); } };
const bytesOf = (body) => Buffer.from(JSON.stringify(body));
const verify = (bytes) => ({ body: JSON.parse(String(bytes)), digest: sha256b64(bytes), hash: sha256b64(Buffer.concat([Buffer.from("signed:"), bytes])) });
const bodyOf = (bytes) => JSON.parse(String(bytes));
const entry = (agent, client = "claude") => ({ agent, client, tags: [], config: { x: 1 } });

async function setup({ resolveCli } = {}) {
  const s = tmpDir("sb-user-fx-");
  const store = await HostStore.open(join(s, "state"));
  const procs = new Procs(join(s, "run")), agents = new UserAgents(join(s, "run"));
  // (with a resolver to test: no spawn seam, so the host resolves the agent's binary; no message is sent, nothing runs)
  const turns = new TurnHost({ stateDir: s, procs, marks: new TurnMarks(join(s, "turns")), homeOf: (a) => join(s, "agents", a, "home"),
    ...(resolveCli ? {} : { spawnFn: (bin, argv, o) => spawn(process.execPath, [FAKE, ...argv], o) }) });
  const audits = [];
  const adapters = { appendIntent: async () => {}, openIntents: async () => [], audit: (r) => { audits.push(r); } };
  const fenceDir = join(s, "fence");
  const fx = userEffects({ store, adapters, agents, procs, turns, fenceDir, s, caCheck: () => true, ...(resolveCli ? { resolveCli } : {}) }); // (the fake CLIs: no CA bundle needed)
  const sup = new Supervisor({ store, fx, verify, bodyOf, fenceDir, restoreState: () => null });
  const replies = (a) => { try { return readFileSync(join(s, "agents", a, "replies.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)); } catch { return []; } };
  return { s, store, sup, fx, procs, agents, turns, audits, fenceDir, replies, close: async () => { turns.stop(); await sup.close(); await store.close(); } };
}

test("a grant with a claude agent applies with no systemd and no root: active, acknowledged as restarted; a message gets its reply; a grant without it stops it, its groups proven empty", async () => {
  const h = await setup();
  const A = newId();
  const r = await h.sup.submit({ kind: "grant", bytes: bytesOf({ gen: 1, agents: [entry(A)] }) });
  assert.equal(r.status, "applied", JSON.stringify(r));
  assert.deepEqual(r.ack, { narrowed: false, restarted: [A] });
  assert.ok(h.agents.get(A).active && h.turns.active(A));
  assert.ok(existsSync(join(h.s, "agents", A, "home")), "provisioned: the agent's home");
  assert.deepEqual(JSON.parse(readFileSync(join(h.s, "acks", "1.json"), "utf8")), { gen: 1, ack: r.ack }, "the ack recorded");
  sendLocal(h.s, A, "hi");
  h.turns.poll();
  await until(() => h.replies(A).some((x) => x.type === "turn_ended"));
  assert.match(h.replies(A).find((x) => x.type === "reply").text, /^echo: hi /);
  const r2 = await h.sup.submit({ kind: "grant", bytes: bytesOf({ gen: 2, agents: [] }) });
  assert.equal(r2.status, "applied", JSON.stringify(r2));
  assert.equal(r2.ack.narrowed, true);
  assert.ok(!h.agents.get(A).active && !h.turns.active(A), "stopped");
  assert.equal(h.procs.count(A), 0);
  await h.close();
});

test("an agent whose runtime isn't valid (runtimes.json names an unknown CLI) fails its start preflight_missing, recorded on the agent, the grant still applies; a codex agent starts", async () => {
  const h = await setup();
  const [C, X] = [newId(), newId()];
  fs.writeFileSync(join(h.s, "runtimes.json"), JSON.stringify({ [X]: { cli: "gemini" } }));
  const r = await h.sup.submit({ kind: "grant", bytes: bytesOf({ gen: 1, agents: [entry(C, "codex"), entry(X)] }) });
  assert.equal(r.status, "applied", JSON.stringify(r));
  assert.deepEqual(r.ack.restarted, [C]);
  assert.equal(h.store.registry.agent(X).start_failed, "preflight_missing");
  assert.ok(!h.agents.get(X).active && h.agents.get(C).active);
  await h.close();
});

test("a fenced agent isn't started; a masked one refuses its start (start throws)", async () => {
  const h = await setup();
  const A = newId();
  fs.mkdirSync(h.fenceDir, { recursive: true });
  raiseFence("agent", A, { dir: h.fenceDir });
  const r = await h.sup.submit({ kind: "grant", bytes: bytesOf({ gen: 1, agents: [entry(A)] }) });
  assert.deepEqual(r.ack?.restarted ?? [], []);
  assert.ok(!h.agents.get(A).active, "fenced: not started");
  h.agents.set(A, { masked: true });
  await assert.rejects(h.fx.start(A, 1000), /masked/);
  await h.close();
});

test("containment kills every recorded group, proves them empty and raises no fence", async () => {
  const h = await setup();
  const A = newId();
  const p = spawn("sleep", ["30"], { detached: true, stdio: "ignore" });
  h.procs.add(A, p.pid);
  const sys = userContainSys(h.procs, { ms: 5000 });
  assert.deepEqual(await sys.stopAll(), { proven: true });
  assert.deepEqual(await sys.stopBroker(), { proven: true });
  assert.equal(h.procs.of(null).length, 0);
  assert.ok(!existsSync(h.fenceDir) || readdirSync(h.fenceDir).filter((n) => !n.startsWith(".")).length === 0, "no fence raised");
  void FleetError;
  await h.close();
});

test("the qualification check passes on the user mode's version form; the state directory and its paths; the machine id falls back to the state directory's own, made once", async () => {
  const { hostSystemdPreflight } = await import("../lib/fleet/host/host-preflight.mjs");
  const { NO_SYSTEMD_VERSION, stateDir, userMachineId, userPaths } = await import("../lib/fleet/host/user-mode.mjs");
  assert.equal(await hostSystemdPreflight(async () => NO_SYSTEMD_VERSION, 1000), null);
  const home = tmpDir("sb-user-home-");
  const s = stateDir({ XDG_STATE_HOME: join(home, "xdg") }, { home });
  assert.equal(s, join(home, "xdg", "sagebrush"));
  assert.equal(fs.statSync(s).mode & 0o777, 0o700);
  assert.equal(stateDir({ XDG_STATE_HOME: "relative" }, { home }), join(home, ".local", "state", "sagebrush"), "a relative XDG_STATE_HOME is ignored");
  assert.deepEqual({ ...userPaths(s), restoreRoots: [...userPaths(s).restoreRoots] }, { lock: join(s, "host.lock"), resetPending: join(s, "reset-pending"), keys: join(s, "keys"),
    identity: join(s, "identity"), top: s, restoreRoots: [join(s, "agents")] });
  const noEtc = { ...fs, readFileSync: (p, e) => { if (p === "/etc/machine-id") throw Object.assign(new Error("none"), { code: "ENOENT" }); return fs.readFileSync(p, e); } };
  const m = userMachineId(s, { fsx: noEtc });
  const first = m();
  assert.match(first, /^[0-9a-f]{32}\n$/);
  assert.equal(m(), first, "made once");
});

test("install on first use: an agent's start resolves its CLI's pinned binary, saying how far the install got and then which binary and version run", async () => {
  const calls = [];
  const h = await setup({ resolveCli: async (runtime, { onProgress }) => {
    calls.push(runtime);
    onProgress(16, 64); onProgress(64, 64);
    return { bin: `/cache/${runtime.cli}/bin`, version: "9.9.9", source: "pinned", pinned_at: "2026-11-01", stale: true };
  } });
  const A = newId();
  const r = await h.sup.submit({ kind: "grant", bytes: bytesOf({ gen: 1, agents: [entry(A)] }) });
  assert.equal(r.status, "applied", JSON.stringify(r));
  assert.ok(h.agents.get(A).active && h.turns.active(A));
  assert.deepEqual(calls.map((c) => c.cli), ["claude"]);
  assert.equal(h.turns.binOf(A), "/cache/claude/bin", "the agent's turns run the resolved binary");
  const recs = h.replies(A).map(({ at, ...x }) => x);
  assert.deepEqual(recs, [
    { type: "installing", cli: "claude", got: 16, size: 64 },
    { type: "installing", cli: "claude", got: 64, size: 64 },
    { type: "cli_bin", cli: "claude", bin: "/cache/claude/bin", version: "9.9.9", source: "pinned", pinned_at: "2026-11-01", stale: true },
  ]);
  await h.close();
});

test("install on first use: a failed install refuses the start preflight_missing, its closed code in a cli_error line; the grant still applies", async () => {
  const h = await setup({ resolveCli: async () => { throw Object.assign(new Error("Claude Code couldn't be downloaded"), { code: "claude_download" }); } });
  const A = newId();
  const r = await h.sup.submit({ kind: "grant", bytes: bytesOf({ gen: 1, agents: [entry(A)] }) });
  assert.equal(r.status, "applied", JSON.stringify(r));
  assert.equal(h.store.registry.agent(A).start_failed, "preflight_missing");
  assert.ok(!h.agents.get(A).active);
  const err = h.replies(A).find((x) => x.type === "cli_error");
  assert.equal(err.code, "claude_download");
  assert.equal(err.cli, "claude");
  // (an error without a closed code is named as the CLI's install failing, never passed through)
  const h2 = await setup({ resolveCli: async () => { throw Object.assign(new Error("odd"), { code: "EWHATEVER" }); } });
  const B = newId();
  await h2.sup.submit({ kind: "grant", bytes: bytesOf({ gen: 1, agents: [entry(B)] }) });
  assert.equal(h2.replies(B).find((x) => x.type === "cli_error").code, "claude_install");
  await h.close();
  await h2.close();
});

test("install on first use: an agent whose runtime opts into PATH (bin: \"path\") gets the PATH binary from the resolver, said as such", async () => {
  const h = await setup({ resolveCli: async (runtime) => ({ bin: runtime.cli, version: runtime.bin === "path" ? "codex-cli 0.1.0" : "x", source: runtime.bin === "path" ? "path" : "pinned" }) });
  const C = newId();
  fs.writeFileSync(join(h.s, "runtimes.json"), JSON.stringify({ [C]: { cli: "codex", bin: "path" } }));
  const r = await h.sup.submit({ kind: "grant", bytes: bytesOf({ gen: 1, agents: [entry(C, "codex")] }) });
  assert.equal(r.status, "applied", JSON.stringify(r));
  const { at, ...said } = h.replies(C).find((x) => x.type === "cli_bin");
  assert.deepEqual(said, { type: "cli_bin", cli: "codex", bin: "codex", version: "codex-cli 0.1.0", source: "path" });
  await h.close();
});

test("review round 1 (b): an install outliving its start (the signal aborted), or one the agent is fenced during, activates nothing", async () => {
  let release;
  const slow = new Promise((r) => { release = r; });
  const ac = new AbortController();
  const h = await setup({ resolveCli: async () => { await slow; return { bin: "/cache/claude/bin", version: "9", source: "pinned" }; } });
  const A = newId();
  h.agents.set(A, { config: entry(A) });
  const started = h.fx.start(A, 1000, ac.signal);
  ac.abort();
  release();
  await started;
  assert.ok(!h.turns.active(A), "given up: not activated");
  const B = newId();
  h.agents.set(B, { config: entry(B) });
  let release2;
  const slow2 = new Promise((r) => { release2 = r; });
  const h2 = await setup({ resolveCli: async () => { await slow2; return { bin: "/cache/claude/bin", version: "9", source: "pinned" }; } });
  h2.agents.set(B, { config: entry(B) });
  const s2 = h2.fx.start(B, 1000);
  fs.mkdirSync(h2.fenceDir, { recursive: true });
  raiseFence("agent", B, { dir: h2.fenceDir });
  release2();
  await s2;
  assert.ok(!h2.turns.active(B), "fenced meanwhile: not activated");
  await h.close();
  await h2.close();
});

test("review round 1 (b): at the host's start, the agents that were active come back with the binary their resolve gives, never the CLI's name", async () => {
  const h = await setup({ resolveCli: async (runtime) => ({ bin: `/cache/${runtime.cli}/bin`, version: "9", source: "pinned" }) });
  const [A, B] = [newId(), newId()];
  h.agents.set(A, { config: entry(A), active: true });
  h.agents.set(B, { config: entry(B), active: true });
  await reactivateAgents({ s: h.s, agents: h.agents, turns: h.turns, fenceDir: h.fenceDir, resolveCliFn: async (runtime) => ({ bin: `/cache/${runtime.cli}/bin`, version: "9", source: "pinned" }) });
  assert.equal(h.turns.binOf(A), "/cache/claude/bin");
  assert.equal(h.turns.binOf(B), "/cache/claude/bin");
  // (one that can't be resolved stays inactive, its cli_error said)
  const C = newId();
  h.agents.set(C, { config: entry(C), active: true });
  h.turns.deactivate?.(A);
  await reactivateAgents({ s: h.s, agents: { active: () => [C], get: (a) => h.agents.get(a) }, turns: h.turns, fenceDir: h.fenceDir, resolveCliFn: async () => { throw Object.assign(new Error("no"), { code: "claude_download" }); } });
  assert.ok(!h.turns.active(C));
  assert.equal(h.replies(C).find((x) => x.type === "cli_error").code, "claude_download");
  await h.close();
});

test("security review N2 on #341: at the host's start, an agent fenced or masked while its binary resolves is not activated", async () => {
  const h = await setup({ resolveCli: async () => ({ bin: "/cache/claude/bin", version: "9", source: "pinned" }) });
  const [A, B] = [newId(), newId()];
  h.agents.set(A, { config: entry(A), active: true });
  h.agents.set(B, { config: entry(B), active: true });
  const slow = (onWait) => async () => { await onWait(); return { bin: "/cache/claude/bin", version: "9", source: "pinned" }; };
  fs.mkdirSync(h.fenceDir, { recursive: true });
  await reactivateAgents({ s: h.s, agents: { active: () => [A], get: (a) => h.agents.get(a) }, turns: h.turns, fenceDir: h.fenceDir, resolveCliFn: slow(async () => { raiseFence("agent", A, { dir: h.fenceDir }); }) });
  assert.ok(!h.turns.active(A), "fenced meanwhile");
  await reactivateAgents({ s: h.s, agents: { active: () => [B], get: (a) => h.agents.get(a) }, turns: h.turns, fenceDir: h.fenceDir, resolveCliFn: slow(async () => { h.agents.set(B, { masked: true }); }) });
  assert.ok(!h.turns.active(B), "masked meanwhile");
  await h.close();
});

test("tests review on #341: the host's own start (userDeps' effects) brings active agents back with the resolved binary, never the CLI's name", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const s = tmpDir("sb-user-restart-");
  const resolveCli = async (runtime) => ({ bin: `/cache/${runtime.cli}/bin`, version: "9", source: "pinned" });
  const d = await userDeps(s, { terminated: new Promise(() => {}), out: () => {}, listen: [], resolveCli });
  const A = newId();
  d.agents.set(A, { config: entry(A), active: true });
  const stop = d.inputs({});
  d.effects({ store: null, adapters: {} });
  await until(() => d.turns.active(A));
  assert.equal(d.turns.binOf(A), "/cache/claude/bin");
  await stop();
});

test("automated final round at c7c014d (3, 5): a start given up while its binary resolves says no cli_bin; a recovery whose binary resolves after the drain activates nothing", async () => {
  let release;
  const slow = new Promise((r) => { release = r; });
  const ac = new AbortController();
  const h = await setup({ resolveCli: async () => { await slow; return { bin: "/cache/claude/bin", version: "2.0.0", source: "path" }; } });
  const A = newId();
  h.agents.set(A, { config: entry(A) });
  const started = h.fx.start(A, 1000, ac.signal);
  ac.abort();
  release();
  await started;
  assert.ok(!h.turns.active(A));
  assert.equal(h.replies(A).filter((x) => x.type === "cli_bin").length, 0, "no cli_bin for a binary that never ran");
  // (the drain returns while a recovery still resolves: nothing is activated after it, and no cli_bin said)
  let release2;
  const slow2 = new Promise((r) => { release2 = r; });
  const B = newId();
  h.agents.set(B, { config: entry(B), active: true });
  const back = reactivateAgents({ s: h.s, agents: { active: () => [B], get: (a) => h.agents.get(a) }, turns: h.turns, fenceDir: h.fenceDir, resolveCliFn: async () => { await slow2; return { bin: "/cache/claude/bin", version: "9", source: "pinned" }; } });
  assert.equal(await h.turns.drain(5_000), true);
  release2();
  await back;
  assert.ok(!h.turns.active(B), "drained: not activated");
  assert.equal(h.turns.binOf(B), null);
  assert.equal(h.replies(B).filter((x) => x.type === "cli_bin").length, 0);
  h.turns.activate(B, { cli: "claude", model: null, args: [] }, "/cache/claude/bin");
  assert.ok(!h.turns.active(B), "no runner at all after the drain");
  await h.close();
});

test("automated final round at f649614 (2, 3): the resolver is asked from the agent's home; a start of an agent already running resolves and says nothing again, its runner keeping its binary", async () => {
  const calls = [];
  const h = await setup({ resolveCli: async (runtime, o) => { calls.push(o.cwd); return { bin: `/v${calls.length}/opencode`, version: `${calls.length}.0.0`, source: "path" }; } });
  const A = newId();
  h.agents.set(A, { config: entry(A) });
  fs.mkdirSync(join(h.s, "agents", A, "home"), { recursive: true });
  await h.fx.start(A, 1000);
  assert.deepEqual(calls, [join(h.s, "agents", A, "home")]);
  assert.equal(h.turns.binOf(A), "/v1/opencode");
  await h.fx.start(A, 1000);
  assert.equal(calls.length, 1, "not resolved again");
  assert.equal(h.turns.binOf(A), "/v1/opencode");
  assert.deepEqual(h.replies(A).filter((x) => x.type === "cli_bin").map((x) => x.bin), ["/v1/opencode"]);
  await h.close();
});
