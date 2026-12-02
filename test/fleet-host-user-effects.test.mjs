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
import { Procs, TurnHost, TurnMarks, UserAgents, sendLocal, userContainSys, userEffects } from "../lib/fleet/host/user-mode.mjs";

const FAKE = fileURLToPath(new URL("./fixtures/host-user/fake-claude.mjs", import.meta.url));
const until = async (f, ms = 10_000) => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => { setTimeout(r, 20); }); } };
const bytesOf = (body) => Buffer.from(JSON.stringify(body));
const verify = (bytes) => ({ body: JSON.parse(String(bytes)), digest: sha256b64(bytes), hash: sha256b64(Buffer.concat([Buffer.from("signed:"), bytes])) });
const bodyOf = (bytes) => JSON.parse(String(bytes));
const entry = (agent, client = "claude") => ({ agent, client, tags: [], config: { x: 1 } });

async function setup() {
  const s = mkdtempSync(join(tmpdir(), "sb-user-fx-"));
  const store = await HostStore.open(join(s, "state"));
  const procs = new Procs(join(s, "run")), agents = new UserAgents(join(s, "run"));
  const turns = new TurnHost({ stateDir: s, procs, marks: new TurnMarks(join(s, "turns")), homeOf: (a) => join(s, "agents", a, "home"),
    spawnFn: (bin, argv, o) => spawn(process.execPath, [FAKE, ...argv], o) });
  const audits = [];
  const adapters = { appendIntent: async () => {}, openIntents: async () => [], audit: (r) => { audits.push(r); } };
  const fenceDir = join(s, "fence");
  const fx = userEffects({ store, adapters, agents, procs, turns, fenceDir, s, caCheck: () => true }); // (the fake CLIs: no CA bundle needed)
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
  const home = mkdtempSync(join(tmpdir(), "sb-user-home-"));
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
