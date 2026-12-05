#!/usr/bin/env node
// The weekly pin bump (the coordinator's condition on install on first use, Dec 4 2026: pins can't go stale). For each
// agent CLI the agent installs on first use (Claude Code, Codex, OpenCode), npm's latest release against the pin.
//
//   node scripts/pin-bump.mjs check   lists each pin, its age and npm's latest; exit 1 when any is behind or stale
//   node scripts/pin-bump.mjs apply   moves every pin that's behind to npm's latest, in this checkout:
//     - claude: the Claude Agent SDK dependency (package.json and npm-shrinkwrap.json, via npm --ignore-scripts), then
//       lib/claude-pin.json from scripts/tool-pin.mjs, with the Claude Code version that SDK release ships;
//     - codex: lib/codex-pin.json from scripts/codex-pin.mjs; opencode: lib/opencode-pin.json from scripts/tool-pin.mjs;
//     each with pinnedAt today.
// The job that runs apply runs the agent's tests on the result and opens a PR only when they pass; the PR is the
// reviewed edit (a Codex bump also passes its protocol contract, test/codex-contract rows, or it doesn't merge).

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { pinAgeDays, STALE_DAYS } from "../lib/tool-fetch.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const PIN_FILES = { claude: "lib/claude-pin.json", codex: "lib/codex-pin.json", opencode: "lib/opencode-pin.json" };
/** Each tool: its npm package whose latest is the release to pin, and the pin's version key. */
export const SOURCES = Object.freeze({
  claude: { pkg: "@anthropic-ai/claude-agent-sdk", key: "sdkVersion" },
  codex: { pkg: "@openai/codex", key: "version" },
  opencode: { pkg: "opencode-ai", key: "version" },
});

/** npm's latest release of each tool: { claude: { version, claudeCodeVersion }, codex: { version }, opencode: { version } }. */
export async function latest({ fetchFn = fetch } = {}) {
  const out = {};
  for (const [tool, s] of Object.entries(SOURCES)) {
    const res = await fetchFn(`https://registry.npmjs.org/${s.pkg}/latest`);
    // (an error answer is never a release to pin, whatever its body says)
    if (!res.ok) throw new Error(`${tool}: npm answered ${res.status}`);
    const m = await res.json();
    if (typeof m?.version !== "string" || !/^\d+\.\d+\.\d+$/.test(m.version)) throw new Error(`${tool}: npm's latest isn't a release version`);
    if (tool === "claude" && !(typeof m.claudeCodeVersion === "string" && /^\d+\.\d+\.\d+$/.test(m.claudeCodeVersion))) throw new Error("claude: npm's latest SDK doesn't name the Claude Code release it ships");
    out[tool] = { version: m.version, ...(tool === "claude" ? { claudeCodeVersion: m.claudeCodeVersion } : {}) };
  }
  return out;
}

/** -1, 0 or 1 as release version a is older than, the same as or newer than b (x.y.z only). */
export function versionOrder(a, b) {
  const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  return 0;
}

/** Each pin's state against npm's latest: [{ tool, pinned, latest, age, behind, ahead, stale }]. ahead: npm's latest is
 *  OLDER than the pin (a release withdrawn): said, never applied, so a pin never moves down. */
export function compare(pins, newest, now = Date.now()) {
  return Object.entries(SOURCES).map(([tool, s]) => {
    const pinned = pins[tool]?.[s.key] ?? null, age = pinAgeDays(pins[tool], now);
    const order = pinned === null ? -1 : versionOrder(pinned, newest[tool].version);
    return { tool, pinned, latest: newest[tool].version, age, behind: order < 0, ahead: order > 0, stale: age === null || age > STALE_DAYS };
  });
}

/** check's exit status: 1 when any pin is behind, ahead or stale (each needs a person or the job), else 0. */
export const exitCode = (rows) => (rows.some((r) => r.behind || r.ahead || r.stale) ? 1 : 0);

/** npm's arguments for moving the SDK dependency: exact, and never running a package's install scripts. */
export const npmInstallArgs = (pkg, v) => ["install", "--save-exact", "--ignore-scripts", "--no-audit", "--no-fund", `${pkg}@${v}`];

const prop = (work) => join(work, "proposal.json");
const readPin = (tool) => JSON.parse(readFileSync(join(ROOT, PIN_FILES[tool]), "utf8"));
const today = () => new Date().toISOString().slice(0, 10);
const node = (args) => execFileSync(process.execPath, args, { cwd: ROOT, stdio: ["ignore", "inherit", "inherit"] });

/** Moves one pin to npm's latest. run: { node(args), npm(args) } (the real ones by default; tests stand in). */
export function apply(tool, newest, { root = ROOT, run = { node, npm: (args) => execFileSync("npm", args, { cwd: root, stdio: "inherit" }) } } = {}) {
  const work = mkdtempSync(join(process.env.TMPDIR || tmpdir(), "pin-bump-"));
  try {
    const pinPath = join(root, PIN_FILES[tool]), oldText = readFileSync(pinPath, "utf8"), old = JSON.parse(oldText), v = newest[tool].version;
    // (the new pin is made first, every platform fetched and checked; only then is anything in the checkout changed.
    //  The pin file is written before the SDK dependency moves, and put back if that move fails: a failure at either
    //  step leaves the dependency and the pin as they were, never one moved without the other)
    if (tool === "codex") run.node(["scripts/codex-pin.mjs", v, prop(work)]);
    else run.node(["scripts/tool-pin.mjs", tool, v, prop(work)]);
    const p = JSON.parse(readFileSync(prop(work), "utf8"));
    const next = tool === "claude"
      ? { comment: old.comment, claudeCodeVersion: newest.claude.claudeCodeVersion, sdkVersion: v, pinnedAt: today(), platforms: p.platforms }
      : { comment: old.comment, version: v, pinnedAt: today(), platforms: p.platforms };
    writeFileSync(pinPath, JSON.stringify(next, null, 1) + "\n");
    if (tool === "claude") {
      // (the manifest and shrinkwrap as they were, put back with the pin if npm fails or doesn't record the release
      //  in both: npm's own config (save=false) or a file it can't write never leaves the versions apart)
      const deps = ["package.json", "npm-shrinkwrap.json"].map((f) => [join(root, f), readFileSync(join(root, f), "utf8")]);
      const back = () => { writeFileSync(pinPath, oldText); for (const [f, t] of deps) writeFileSync(f, t); };
      try {
        run.npm(npmInstallArgs(SOURCES.claude.pkg, v));
        const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
        const wrap = JSON.parse(readFileSync(join(root, "npm-shrinkwrap.json"), "utf8"));
        const name = SOURCES.claude.pkg;
        if (pkg.dependencies?.[name] !== v || wrap.packages?.[`node_modules/${name}`]?.version !== v) throw new Error(`npm didn't record ${name}@${v} in package.json and npm-shrinkwrap.json`);
        // (package.json as it was but for the SDK's version line: npm rewrites the whole file (it reflows lists), and the
        //  weekly job's PR step takes a package.json change only if it is that one line)
        const [pkgPath, pkgText] = deps[0];
        const line = new RegExp(`("${name.replace(/[/.]/g, "\\$&")}": ")[^"]+(")`);
        if (!line.test(pkgText)) throw new Error(`package.json has no ${name} line to move`);
        const next = pkgText.replace(line, `$1${v}$2`);
        if (JSON.stringify(JSON.parse(next)) !== JSON.stringify(pkg)) throw new Error("package.json: npm changed more than the SDK's version");
        writeFileSync(pkgPath, next);
      } catch (e) { back(); throw e; }
    }
  } finally { rmSync(work, { recursive: true, force: true }); }
}

/** A pin that is still npm's latest: its pinnedAt set to today, the rest of the file as it is. */
export function refreshDate(tool, { root = ROOT, day = today() } = {}) {
  const f = join(root, PIN_FILES[tool]);
  const pin = JSON.parse(readFileSync(f, "utf8"));
  writeFileSync(f, JSON.stringify({ ...pin, pinnedAt: day }, null, 1) + "\n");
}

async function main([cmd]) {
  if (cmd !== "check" && cmd !== "apply") { console.error("usage: node scripts/pin-bump.mjs check|apply"); process.exit(2); }
  const newest = await latest();
  const rows = compare(Object.fromEntries(Object.keys(SOURCES).map((t) => [t, readPin(t)])), newest);
  for (const r of rows) console.log(`${r.tool}: pinned ${r.pinned} (${r.age ?? "?"} days), npm ${r.latest}${r.behind ? "  BEHIND" : ""}${r.ahead ? "  AHEAD (npm's latest is older: not moved)" : ""}${r.stale ? "  STALE" : ""}`);
  if (cmd === "check") process.exit(exitCode(rows));
  for (const r of rows) if (r.behind) { console.log(`${r.tool}: ${r.pinned} -> ${r.latest}`); apply(r.tool, newest); }
  // (stale but already npm's latest: still the release to run, as checked today; its date is moved, nothing else)
  for (const r of rows) if (!r.behind && !r.ahead && r.stale) { console.log(`${r.tool}: ${r.pinned} is npm's latest; pinnedAt today`); refreshDate(r.tool); }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) await main(process.argv.slice(2));
