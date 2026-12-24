// Pins can't go stale (the coordinator's condition on install on first use): each pin's date, the host saying a pin
// is stale where it runs (cli_bin's stale), and the weekly bump's check against npm's latest (scripts/pin-bump.mjs).
// A stand-in for fetch; no network.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { writeFileSync as wfs } from "node:fs";
import { join, join as pjoin } from "node:path";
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

test("the weekly job (.github/workflows/pin-bump.yml): the bumped code runs only with a read-only token; the job that can write runs none of it and takes only the pin files (B1)", () => {
  const y = readFileSync(new URL("../.github/workflows/pin-bump.yml", import.meta.url), "utf8").replace(/\r\n/g, "\n"); // (a Windows checkout's line ends)
  const job = (name) => { const m = new RegExp(`\\n  ${name}:\\n([\\s\\S]*?)(?=\\n  [a-z]+:\\n|$)`).exec(y); assert.ok(m, name); return m[1]; };
  assert.match(y, /\npermissions: \{\}\n/, "no permissions by default");
  const bump = job("bump"), pr = job("pr");
  assert.match(bump, /permissions:\n\s+contents: read\n\s+outputs:/, "bump: contents: read, and nothing else");
  assert.doesNotMatch(bump, /write/, "bump: no write permission");
  assert.match(bump, /persist-credentials: false/);
  assert.match(bump, /pin-bump\.mjs apply/);
  assert.match(bump, /node --test/, "bump: the whole suite runs on the result");
  // (automated final round at 1d7a192, backlog: the suite's failure still fails the step through the tee, and its
  //  counts and skipped tests go into the summary the PR shows)
  assert.match(bump, /set -o pipefail\n\s+node scripts\/tmp-guard\.mjs -- node --test [^\n]*\| tee suite\.log\n/, "bump: the suite's status survives the tee");
  assert.match(bump, /Skipped there:"; grep -E '\^\\s\*﹣ ' suite\.log/, "bump: each skipped test in the summary");
  assert.match(bump, /grep -E '\^ℹ \(tests\|pass\|fail\|cancelled\|skipped\|todo\) ' suite\.log/, "bump: the suite's counts in the summary");
  assert.match(pr, /contents: write/);
  assert.match(pr, /needs: bump/);
  // (the writing job runs nothing from the bumped tree: no npm, no node, no script of the repository)
  for (const line of pr.split("\n").filter((l) => !/^\s*#/.test(l))) assert.doesNotMatch(line, /(?:^|[\s;&|(])(?:npm|npx|node)\s|\bscripts\//, line);
  assert.match(pr, /lib\/\(claude\|codex\|opencode\)-pin\\\.json\|package\\\.json\|npm-shrinkwrap\\\.json/, "pr: the file allowlist");
  assert.match(pr, /gh pr create/);
  assert.doesNotMatch(y, /gh pr merge|--auto\b|auto-merge/, "never merged automatically");
});

test("tests review on #348: the pr job's own checks, run with bash on crafted patches: only a version move of the allowed files passes", { skip: process.platform !== "linux" }, async () => {
  const { execFileSync, spawnSync } = await import("node:child_process");
  const { mkdirSync, symlinkSync, chmodSync } = await import("node:fs");
  const { tmpDir } = await import("./tmp-dirs.mjs");
  const y = readFileSync(new URL("../.github/workflows/pin-bump.yml", import.meta.url), "utf8").replace(/\r\n/g, "\n"); // (a Windows checkout's line ends)
  // (a step's run: block, by its name, as the runner gets it: the block's lines less their indentation)
  const runOf = (name) => {
    const at = y.indexOf(`- name: ${name}\n`);
    assert.ok(at >= 0, name);
    const lines = y.slice(at).split("\n");
    const r = lines.findIndex((l) => /^\s+run: \|$/.test(l));
    const body = [];
    let indent = null;
    for (const l of lines.slice(r + 1)) {
      if (l.trim() === "") { body.push(""); continue; }
      const n = l.length - l.trimStart().length;
      if (indent === null) indent = n;
      if (n < indent) break;
      body.push(l.slice(indent));
    }
    return body.join("\n");
  };
  const checks = `${runOf("check the patch's files")}\n${runOf("check the dependency changes")}\n`;
  // (a small checkout: the files the job may change, as main has them, committed)
  const repo = tmpDir("sb-pin-job-"), patchDir = tmpDir("sb-pin-patch-"); // (the patch outside the checkout, in a directory the run removes)
  const git = (...a) => execFileSync("git", a, { cwd: repo, encoding: "utf8" });
  git("init", "-q");
  git("config", "user.email", "t@example.invalid"); git("config", "user.name", "t");
  mkdirSync(join(repo, "lib"));
  for (const f of ["package.json", "npm-shrinkwrap.json", "lib/claude-pin.json", "lib/codex-pin.json", "lib/opencode-pin.json"]) wfs(join(repo, f), readFileSync(new URL(`../${f}`, import.meta.url)));
  // (files the job may not change, there on main: only the file allowlist refuses a change to them)
  mkdirSync(join(repo, "x"));
  wfs(join(repo, "README.md"), "readme\n");
  wfs(join(repo, "x", "package.json"), "{}\n");
  git("add", "-A"); git("commit", "-qm", "main");
  const sdk = "@anthropic-ai/claude-agent-sdk";
  const edit = (f, fn) => wfs(join(repo, f), fn(readFileSync(join(repo, f), "utf8")));
  // (the SDK's version as main has it now, and one above it: never a fixed number, so a real bump of main's SDK
  //  can't make the version move a no-op (automated final round at 1d7a192 (3)))
  const cur = JSON.parse(readFileSync(join(repo, "package.json"), "utf8")).dependencies[sdk];
  const next = cur.replace(/\d+$/, (n) => String(Number(n) + 1000));
  const bumpSdk = () => {
    const was = [readFileSync(join(repo, "package.json"), "utf8"), readFileSync(join(repo, "lib/claude-pin.json"), "utf8")];
    edit("package.json", (t) => t.replace(`"${sdk}": "${cur}"`, `"${sdk}": "${next}"`));
    edit("npm-shrinkwrap.json", (t) => { const w = JSON.parse(t); const e = w.packages[`node_modules/${sdk}`]; e.version = next; e.resolved = e.resolved.replace(cur, next); return JSON.stringify(w, null, 2) + "\n"; });
    edit("lib/claude-pin.json", (t) => t.replace(`"sdkVersion": "${cur}"`, `"sdkVersion": "${next}"`));
    // (each of the three files really moved)
    assert.notEqual(readFileSync(join(repo, "package.json"), "utf8"), was[0], "the SDK's line moved");
    assert.notEqual(readFileSync(join(repo, "lib/claude-pin.json"), "utf8"), was[1], "the pin moved");
  };
  // (each case: make the change, take it as a patch, put main back, run the checks on it)
  const run = (make) => {
    make();
    const patch = join(patchDir, "case.patch");
    git("add", "-A");
    wfs(patch, git("diff", "--cached", "--binary"));
    git("reset", "-q", "--hard");
    git("clean", "-qfdx");
    const r = spawnSync("bash", ["-e", "-c", checks], { cwd: repo, env: { ...process.env, PATCH: patch }, encoding: "utf8" });
    git("reset", "-q", "--hard"); git("clean", "-qfdx");
    return r.status;
  };
  assert.equal(run(bumpSdk), 0, "a version move of the SDK and its pin passes");
  const refused = {
    "a new file": () => { bumpSdk(); wfs(join(repo, "NEW.md"), "x\n"); },
    "a change to a file outside the allowlist": () => { bumpSdk(); wfs(join(repo, "README.md"), "changed\n"); },
    "a change to a nested package.json (the allowlist matches whole paths)": () => { bumpSdk(); wfs(join(repo, "x", "package.json"), '{"a":1}\n'); },
    "a rename into an allowed name": () => { git("mv", "-f", "lib/codex-pin.json", "lib/claude-pin.json"); },
    "a file made executable": () => { bumpSdk(); chmodSync(join(repo, "package.json"), 0o755); },
    "a file turned into a link": () => { execFileSync("rm", [join(repo, "npm-shrinkwrap.json")]); symlinkSync("/etc/passwd", join(repo, "npm-shrinkwrap.json")); },
    "another dependency moved": () => { bumpSdk(); edit("package.json", (t) => t.replace(/"ws": "[^"]+"/, '"ws": "9.0.0"')); },
    "a script added": () => { bumpSdk(); edit("package.json", (t) => t.replace('"license":', '"scripts": { "postinstall": "true" },\n  "license":')); },
    "a script added in the shrinkwrap": () => { bumpSdk(); edit("npm-shrinkwrap.json", (t) => t.replace(`"version": "${next}",`, `"version": "${next}",\n      "postinstall": "true",`)); },
    "a package that gains an install script": () => { bumpSdk(); edit("npm-shrinkwrap.json", (x) => x.replace(`"version": "${next}",`, `"version": "${next}",\n      "hasInstallScript": true,`)); },
    "a source off the registry": () => { bumpSdk(); edit("npm-shrinkwrap.json", (t) => t.replace(/"resolved": "https:\/\/registry\.npmjs\.org\/@anthropic-ai\/claude-agent-sdk\/-\//, '"resolved": "https://evil.example/')); },
  };
  for (const [what, make] of Object.entries(refused)) assert.notEqual(run(make), 0, `refused: ${what}`);
  // (and the jobs' own settings, exactly)
  assert.equal((y.match(/persist-credentials: false/g) ?? []).length, 2, "both checkouts keep no credential");
  // (automated review at 1088509 (1): both jobs check out main, so a manual run from another branch carries none of its commits)
  assert.equal((y.match(/\n          ref: main\n          persist-credentials: false\n/g) ?? []).length, 2, "both checkouts: main");
  // (tests review on #348: the suite runs whenever there is a change, under the same condition as the upload the pr job
  //  consumes, so a PR can never say "the whole suite passed" for a run that skipped it)
  const changed = "if: steps.diff.outputs.changed == 'true'";
  // (the bump job's steps, each from its "- " line; the three that matter, by what they run)
  const steps = y.slice(y.indexOf("\n  bump:\n"), y.indexOf("\n  pr:\n")).split("\n      - ").slice(1);
  const at = (re) => steps.findIndex((t) => re.test(t));
  // (the second install: the bumped tree's own; the first runs before the bump)
  const [install, suite, upload] = [steps.findLastIndex((t) => /run: npm ci --ignore-scripts/.test(t)), at(/node --test --test-force-exit --test-timeout=600000 "test\/\*\.test\.mjs"/), at(/uses: actions\/upload-artifact@/)];
  assert.ok(install >= 0 && suite > install && upload > suite, "install, then the suite, then the upload");
  for (const i of [install, suite, upload]) assert.ok(steps[i].startsWith(changed), `one condition on: ${steps[i].split("\n")[1] ?? steps[i]}`);
  // (tests review on #349: the suite fails the job, and runs the root rows as the test workflow does)
  assert.doesNotMatch(steps[suite], /continue-on-error/, "the suite's failure fails the job");
  assert.match(steps[suite], /\n        env:\n(?:          #[^\n]*\n)*          SB_TEST_SUDO: "1"(?:\n|$)/, "the suite runs the root rows");
  // (security N4 on #348: the summary's lines from the bumped code's output carry no backtick)
  assert.equal((steps[suite].match(/suite\.log \| tr -d '`'/g) ?? []).length, 2, "both summary greps strip backticks");
  assert.equal(y.split(changed).length - 1, 3, "only those three steps are conditional");
  for (const l of y.split("\n").filter((x) => /npm ci/.test(x) && !/^\s*#/.test(x))) assert.match(l, /npm ci --ignore-scripts$/, l);
  assert.match(y, /\n  bump:\n[\s\S]*?\n    permissions:\n      contents: read\n    outputs:/, "bump: exactly contents: read");
  assert.match(y, /\n  pr:\n[\s\S]*?\n    permissions:\n      contents: write\n      pull-requests: write\n    steps:/, "pr: exactly contents and pull-requests write");
});
