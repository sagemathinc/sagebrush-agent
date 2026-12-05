// Pins can't go stale (the coordinator's condition on install on first use): each pin's date, the host saying a pin
// is stale where it runs (cli_bin's stale), and the weekly bump's check against npm's latest (scripts/pin-bump.mjs).
// A stand-in for fetch; no network.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { writeFileSync as wfs } from "node:fs";
import { join as pjoin } from "node:path";
import { test } from "node:test";
import { resolveCli } from "../lib/fleet/host/cli-bins.mjs";
import { pinAgeDays, STALE_DAYS } from "../lib/tool-fetch.mjs";
import { apply, compare, exitCode, latest, npmInstallArgs, refreshDate, SOURCES, versionOrder } from "../scripts/pin-bump.mjs";

const DAY = 86_400_000;
const SDK = "@anthropic-ai/claude-agent-sdk";
/** A checkout's package.json and npm-shrinkwrap.json at SDK release v (also npm's stand-in, moving both to v). */
function deps2(root, v) {
  wfs(pjoin(root, "package.json"), JSON.stringify({ dependencies: { [SDK]: v } }, null, 2) + "\n");
  wfs(pjoin(root, "npm-shrinkwrap.json"), JSON.stringify({ packages: { [`node_modules/${SDK}`]: { version: v } } }, null, 2) + "\n");
}
async function deps(root, v = "0.3.330") { deps2(root, v); }
const at = (d) => Date.parse(`${d}T00:00:00Z`);

test("every pin carries the day it was pinned", () => {
  for (const f of ["claude", "codex", "opencode"]) {
    const pin = JSON.parse(readFileSync(new URL(`../lib/${f}-pin.json`, import.meta.url), "utf8"));
    assert.match(pin.pinnedAt, /^\d{4}-\d{2}-\d{2}$/, f);
    assert.ok(pinAgeDays(pin) >= 0, f);
  }
});

test("pinAgeDays: whole days since pinnedAt; none, or not a date: null", () => {
  assert.equal(pinAgeDays({ pinnedAt: "2026-11-01" }, at("2026-12-01") + 5 * 3600_000), 30);
  assert.equal(pinAgeDays({}, Date.now()), null);
  assert.equal(pinAgeDays({ pinnedAt: "yesterday" }, Date.now()), null);
  assert.equal(STALE_DAYS, 30);
});

test("the host says a pin past 30 days is stale where it runs, with its date; a fresh one only its date", async () => {
  const pinned = { codex: async () => ({ bin: "/c/codex", version: "0.171.0" }) };
  const old = await resolveCli({ cli: "codex" }, { pinned, pins: { codex: { pinnedAt: "2026-11-01" } }, now: at("2026-12-02") });
  assert.deepEqual(old, { bin: "/c/codex", version: "0.171.0", source: "pinned", pinned_at: "2026-11-01", stale: true });
  const fresh = await resolveCli({ cli: "codex" }, { pinned, pins: { codex: { pinnedAt: "2026-11-01" } }, now: at("2026-11-20") });
  assert.deepEqual(fresh, { bin: "/c/codex", version: "0.171.0", source: "pinned", pinned_at: "2026-11-01" });
});

test("the weekly check: npm's latest of each tool's package, and which pins are behind or stale", async () => {
  const seen = [];
  const fetchFn = async (url) => { seen.push(url); return new Response(JSON.stringify(url.includes("claude-agent-sdk") ? { version: "0.3.336", claudeCodeVersion: "2.1.336" } : url.includes("codex") ? { version: "0.174.0" } : { version: "1.19.6" })); };
  const newest = await latest({ fetchFn });
  assert.deepEqual(seen.sort(), Object.values(SOURCES).map((s) => `https://registry.npmjs.org/${s.pkg}/latest`).sort());
  assert.deepEqual(newest, { claude: { version: "0.3.336", claudeCodeVersion: "2.1.336" }, codex: { version: "0.174.0" }, opencode: { version: "1.19.6" } });
  const pins = { claude: { sdkVersion: "0.3.330", pinnedAt: "2026-11-21" }, codex: { version: "0.174.0", pinnedAt: "2026-10-01" }, opencode: { version: "1.19.6", pinnedAt: "2026-12-04" } };
  assert.deepEqual(compare(pins, newest, at("2026-12-04")), [
    { tool: "claude", pinned: "0.3.330", latest: "0.3.336", age: 13, behind: true, ahead: false, stale: false },
    { tool: "codex", pinned: "0.174.0", latest: "0.174.0", age: 64, behind: false, ahead: false, stale: true },
    { tool: "opencode", pinned: "1.19.6", latest: "1.19.6", age: 0, behind: false, ahead: false, stale: false },
  ]);
  await assert.rejects(latest({ fetchFn: async () => new Response(JSON.stringify({ version: "latest" })) }), /isn't a release version/);
  // (a pin with no date can't be shown fresh: stale)
  assert.equal(compare({ ...pins, opencode: { version: "1.19.6" } }, newest, at("2026-12-04"))[2].stale, true);
});

test("review round 1: the exit status, a withdrawn latest never moving a pin down, npm's install without scripts, the guards on npm's answer, the date form", async () => {
  const row = (o) => ({ behind: false, ahead: false, stale: false, ...o });
  assert.equal(exitCode([row({}), row({})]), 0);
  assert.equal(exitCode([row({ stale: true })]), 1, "stale alone");
  assert.equal(exitCode([row({ behind: true })]), 1);
  assert.equal(exitCode([row({ ahead: true })]), 1);
  // (npm's latest older than the pin: ahead, not behind; apply moves only what's behind)
  const [c] = compare({ claude: { sdkVersion: "0.3.340", pinnedAt: "2026-12-01" }, codex: { version: "1.0.0" }, opencode: { version: "1.0.0" } },
    { claude: { version: "0.3.336" }, codex: { version: "1.0.0" }, opencode: { version: "1.0.0" } }, at("2026-12-04"));
  assert.equal(c.behind, false);
  assert.equal(c.ahead, true);
  assert.equal(versionOrder("0.10.0", "0.9.9"), 1, "numeric, not text");
  assert.equal(versionOrder("1.2.3", "1.2.3"), 0);
  assert.deepEqual(npmInstallArgs("@anthropic-ai/claude-agent-sdk", "0.3.336"), ["install", "--save-exact", "--ignore-scripts", "--no-audit", "--no-fund", "@anthropic-ai/claude-agent-sdk@0.3.336"]);
  const answer = (o) => async (url) => new Response(JSON.stringify(url.includes("claude-agent-sdk") ? o : { version: "1.0.0" }));
  await assert.rejects(latest({ fetchFn: answer({ version: "0.4.0-beta.1", claudeCodeVersion: "2.2.0" }) }), /isn't a release version/, "a prerelease");
  await assert.rejects(latest({ fetchFn: answer({ version: "0.3.336" }) }), /doesn't name the Claude Code release/);
  await assert.rejects(latest({ fetchFn: answer({ version: "0.3.336", claudeCodeVersion: "next" }) }), /doesn't name the Claude Code release/);
  for (const d of ["2026-1-5", "2026/01/05", "20260105"]) assert.equal(pinAgeDays({ pinnedAt: d }), null, d);
});

test("review round 1 (d): an error answer from npm is never a release; impossible or future pin dates have no age, and the host says stale; a pin still at npm's latest gets today's date, nothing else", async () => {
  const fetchFn = async (url) => new Response(JSON.stringify({ version: "9.9.9", claudeCodeVersion: "9.9.9" }), { status: url.includes("codex") ? 503 : 200 });
  await assert.rejects(latest({ fetchFn }), /codex: npm answered 503/);
  for (const d of ["2026-02-30", "2026-13-01", "2099-01-01"]) assert.equal(pinAgeDays({ pinnedAt: d }, at("2026-12-04")), null, d);
  const pinned = { codex: async () => ({ bin: "/c/codex", version: "x" }) };
  for (const pin of [{ pinnedAt: "2099-01-01" }, {}, { pinnedAt: "2026-02-30" }]) {
    const r = await resolveCli({ cli: "codex" }, { pinned, pins: { codex: pin }, now: at("2026-12-04") });
    assert.equal(r.stale, true, JSON.stringify(pin));
  }
  const { mkdirSync, writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpDir } = await import("./tmp-dirs.mjs");
  const root = tmpDir("sb-pin-refresh-");
  mkdirSync(join(root, "lib"));
  const pin = { comment: "c", version: "1.2.3", pinnedAt: "2026-01-01", platforms: { "linux-x64": { url: "u" } } };
  writeFileSync(join(root, "lib", "opencode-pin.json"), JSON.stringify(pin, null, 1) + "\n");
  refreshDate("opencode", { root, day: "2026-12-04" });
  assert.deepEqual(JSON.parse(readFileSync(join(root, "lib", "opencode-pin.json"), "utf8")), { ...pin, pinnedAt: "2026-12-04" });
});

test("review round 1 (d): a Claude bump makes the new pin before it moves the SDK dependency; the pin's failure leaves both as they were; done, the pin is the new one", async () => {
  const { mkdirSync, writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpDir } = await import("./tmp-dirs.mjs");
  const root = tmpDir("sb-pin-apply-");
  mkdirSync(join(root, "lib"));
  const old = { comment: "c", claudeCodeVersion: "2.1.330", sdkVersion: "0.3.330", pinnedAt: "2026-11-21", platforms: {} };
  writeFileSync(join(root, "lib", "claude-pin.json"), JSON.stringify(old, null, 1) + "\n");
  await deps(root);
  const newest = { claude: { version: "0.3.336", claudeCodeVersion: "2.1.336" } };
  const calls = [];
  // (the platform fetch fails: npm never runs, the pin is untouched)
  assert.throws(() => apply("claude", newest, { root, run: { node: () => { calls.push("pin"); throw new Error("404"); }, npm: () => { calls.push("npm"); } } }), /404/);
  assert.deepEqual(calls, ["pin"]);
  assert.deepEqual(JSON.parse(readFileSync(join(root, "lib", "claude-pin.json"), "utf8")), old);
  // (it works: the pin first, then npm, then the new pin written)
  calls.length = 0;
  apply("claude", newest, { root, run: { node: (args) => { calls.push("pin"); writeFileSync(args.at(-1), JSON.stringify({ platforms: { "linux-x64": { url: "u" } } })); }, npm: (args) => { calls.push(`npm ${args.at(-1)}`); deps2(root, "0.3.336"); } } });
  assert.deepEqual(calls, ["pin", "npm @anthropic-ai/claude-agent-sdk@0.3.336"]);
  const now = JSON.parse(readFileSync(join(root, "lib", "claude-pin.json"), "utf8"));
  assert.equal(now.sdkVersion, "0.3.336");
  assert.equal(now.claudeCodeVersion, "2.1.336");
});

test("automated final round at 01821ce: a platform lookup that names another release, or any error status, never makes a pin; a pin file that can't be written, or an SDK move that fails, leaves the SDK and the pin as they were", async () => {
  const { chmodSync, mkdirSync, writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpDir } = await import("./tmp-dirs.mjs");
  const codexPin = await import("../scripts/codex-pin.mjs");
  const toolPin = await import("../scripts/tool-pin.mjs");
  const work = tmpDir("sb-pin-entry-");
  const answer = (status, body) => async () => ({ ok: status >= 200 && status < 300, status, json: async () => body, arrayBuffer: async () => new ArrayBuffer(0) });
  // (asked for 0.174.0, the registry answers with 0.171.0's platform package: refused)
  await assert.rejects(codexPin.entry("0.174.0", "linux-x64", "x86_64-unknown-linux-musl", work, answer(200, { version: "0.171.0-linux-x64", dist: { tarball: "https://registry.npmjs.org/@openai/codex/-/codex-0.171.0-linux-x64.tgz" } })), /no @openai\/codex@0\.174\.0-linux-x64/);
  // (an error status with a body that looks right: refused, for the lookup and for the archive)
  const meta = { version: "0.174.0-linux-x64", dist: { tarball: "https://registry.npmjs.org/@openai/codex/-/codex-0.174.0-linux-x64.tgz" } };
  await assert.rejects(codexPin.entry("0.174.0", "linux-x64", "x86_64-unknown-linux-musl", work, answer(503, meta)), /answered 503/);
  let n = 0;
  await assert.rejects(codexPin.entry("0.174.0", "linux-x64", "x86_64-unknown-linux-musl", work, async (u) => (n++ === 0 ? answer(200, meta)(u) : answer(503, {})(u))), /answered 503/);
  await assert.rejects(toolPin.entry("opencode", "1.19.7", "linux-x64", work, answer(503, { version: "1.19.7", dist: { tarball: "https://registry.npmjs.org/x.tgz" } })), /answered 503/);
  // (the pin file can't be written: npm never runs; npm fails: the pin is put back)
  const root = tmpDir("sb-pin-ro-");
  mkdirSync(join(root, "lib"));
  const old = { comment: "c", claudeCodeVersion: "2.1.330", sdkVersion: "0.3.330", pinnedAt: "2026-11-21", platforms: {} };
  const pinPath = join(root, "lib", "claude-pin.json");
  writeFileSync(pinPath, JSON.stringify(old, null, 1) + "\n");
  await deps(root);
  const newest = { claude: { version: "0.3.336", claudeCodeVersion: "2.1.336" } };
  const node = (args) => { writeFileSync(args.at(-1), JSON.stringify({ platforms: { "linux-x64": { url: "u" } } })); };
  const calls = [];
  chmodSync(pinPath, 0o444);
  if (process.getuid?.() !== 0) {
    assert.throws(() => apply("claude", newest, { root, run: { node, npm: () => { calls.push("npm"); } } }), /EACCES|EPERM/);
    assert.deepEqual(calls, [], "the SDK never moved");
  }
  chmodSync(pinPath, 0o644);
  assert.throws(() => apply("claude", newest, { root, run: { node, npm: () => { throw new Error("npm failed"); } } }), /npm failed/);
  assert.deepEqual(JSON.parse(readFileSync(pinPath, "utf8")), old, "the pin put back");
  // (automated final round at 3d487f8 (2, 3): npm moves only the manifest (a read-only shrinkwrap), or nothing (save=false),
  //  yet exits 0: refused, and the pin, manifest and shrinkwrap are all as they were)
  const before = ["package.json", "npm-shrinkwrap.json"].map((f) => readFileSync(join(root, f), "utf8"));
  const onlyManifest = () => { writeFileSync(join(root, "package.json"), JSON.stringify({ dependencies: { [SDK]: "0.3.336" } })); };
  for (const npm of [onlyManifest, () => {}]) {
    assert.throws(() => apply("claude", newest, { root, run: { node, npm } }), /didn't record/);
    assert.deepEqual(JSON.parse(readFileSync(pinPath, "utf8")), old);
    assert.deepEqual(["package.json", "npm-shrinkwrap.json"].map((f) => readFileSync(join(root, f), "utf8")), before);
  }
});

test("a Claude bump leaves package.json as it was but for the SDK's version line, however npm rewrites the file; npm changing more than that refuses the bump (the weekly job's PR step takes only that line)", async () => {
  const { mkdirSync, writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpDir } = await import("./tmp-dirs.mjs");
  const root = tmpDir("sb-pin-pkgline-");
  mkdirSync(join(root, "lib"));
  writeFileSync(join(root, "lib", "claude-pin.json"), JSON.stringify({ comment: "c", claudeCodeVersion: "2.1.330", sdkVersion: "0.3.330", pinnedAt: "2026-11-21", platforms: {} }, null, 1) + "\n");
  const original = '{\n  "name": "x",\n  "files": ["bin/", "README.md"],\n  "dependencies": {\n    "@anthropic-ai/claude-agent-sdk": "0.3.330",\n    "ws": "8.22.0"\n  }\n}\n';
  writeFileSync(join(root, "package.json"), original);
  deps2(root, "0.3.330");
  writeFileSync(join(root, "package.json"), original);
  const newest = { claude: { version: "0.3.336", claudeCodeVersion: "2.1.336" } };
  const node = (args) => { writeFileSync(args.at(-1), JSON.stringify({ platforms: {} })); };
  // (npm reflows the whole file, as it does the "files" list)
  const reflow = (extra = {}) => () => {
    const o = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
    o.dependencies[SDK] = "0.3.336"; Object.assign(o, extra);
    writeFileSync(join(root, "package.json"), JSON.stringify(o, null, 4) + "\n");
    const w = JSON.parse(readFileSync(join(root, "npm-shrinkwrap.json"), "utf8")); w.packages[`node_modules/${SDK}`].version = "0.3.336";
    writeFileSync(join(root, "npm-shrinkwrap.json"), JSON.stringify(w, null, 2) + "\n");
  };
  apply("claude", newest, { root, run: { node, npm: reflow() } });
  assert.equal(readFileSync(join(root, "package.json"), "utf8"), original.replace('"0.3.330"', '"0.3.336"'), "only the version line changed");
  // (npm adding anything else: refused, everything put back)
  writeFileSync(join(root, "package.json"), original);
  deps2(root, "0.3.330"); writeFileSync(join(root, "package.json"), original);
  const pin = readFileSync(join(root, "lib", "claude-pin.json"), "utf8");
  assert.throws(() => apply("claude", { claude: { version: "0.3.337", claudeCodeVersion: "2.1.337" } }, { root, run: { node, npm: () => { reflow({ scripts: { postinstall: "x" } })(); const o = JSON.parse(readFileSync(join(root, "package.json"), "utf8")); o.dependencies[SDK] = "0.3.337"; writeFileSync(join(root, "package.json"), JSON.stringify(o)); const w = JSON.parse(readFileSync(join(root, "npm-shrinkwrap.json"), "utf8")); w.packages[`node_modules/${SDK}`].version = "0.3.337"; writeFileSync(join(root, "npm-shrinkwrap.json"), JSON.stringify(w)); } } }), /changed more than/);
  assert.equal(readFileSync(join(root, "package.json"), "utf8"), original, "put back");
  assert.equal(readFileSync(join(root, "lib", "claude-pin.json"), "utf8"), pin, "the pin put back");
});
