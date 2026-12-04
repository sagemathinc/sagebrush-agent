// scripts/bundle-check.sh, the agent bundle's smoke check (CI's bundle job and the release): a fixture bundle passes,
// and each thing the check is for fails it: a dependency that doesn't load, no usage, no installer, a version that
// isn't the tag's, and, for the pod flavor, any @anthropic-ai package.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { tmpDir } from "./tmp-dirs.mjs";

const CHECK = new URL("../scripts/bundle-check.sh", import.meta.url).pathname;

/** A fixture bundle: a package that loads and prints the host's usage; `edit` changes it before it's packed. */
function bundle(edit) {
  const root = tmpDir("sb-bundle-check-");
  const p = join(root, "package");
  for (const d of ["bin", "lib/fleet/host", "scripts", "node_modules/dep"]) mkdirSync(join(p, d), { recursive: true });
  writeFileSync(join(p, "package.json"), JSON.stringify({ name: "sagebrush-agent", version: "1.2.3", dependencies: { dep: "1.0.0" } }));
  writeFileSync(join(p, "node_modules/dep/package.json"), JSON.stringify({ name: "dep", version: "1.0.0", main: "index.js" }));
  writeFileSync(join(p, "node_modules/dep/index.js"), "module.exports = 1;\n");
  writeFileSync(join(p, "lib/fleet/host/user-mode.mjs"), "export {};\n");
  writeFileSync(join(p, "lib/claude-cli.mjs"), "export const NOT_INSTALLED_TEXT = 'x';\nexport const claudeBinary = () => null;\nexport const claudeVersionProblem = (b) => (b ? null : NOT_INSTALLED_TEXT);\n");
  writeFileSync(join(p, "bin/sagebrush-agent.mjs"), "console.error('usage: sagebrush-agent host run'); process.exit(2);\n");
  writeFileSync(join(p, "scripts/user-install.sh"), "#!/bin/sh\n");
  edit?.(p);
  const out = join(root, "b.tgz");
  assert.equal(spawnSync("tar", ["-czf", out, "package"], { cwd: root }).status, 0);
  return out;
}
const check = (...a) => spawnSync("sh", [CHECK, ...a], { encoding: "utf8" });
const checkIn = (cwd, env, ...a) => spawnSync("sh", [CHECK, ...a], { encoding: "utf8", cwd, env: { ...process.env, ...env } });

test("a bundle that loads, prints its usage and holds the installer passes, in both flavors and with its tag", { skip: process.platform === "win32" }, () => {
  const b = bundle();
  for (const r of [check(b, "full"), check(b, "pod"), check(b, "full", "v1.2.3")]) assert.equal(r.status, 0, r.stderr);
});

test("each failure fails the check: a dependency that doesn't load, no usage, no installer, another version, a bad flavor, a pod that finds a Claude Code", { skip: process.platform === "win32" }, () => {
  assert.notEqual(check(bundle((p) => rmSync(join(p, "node_modules/dep"), { recursive: true })), "full").status, 0, "a dependency");
  assert.notEqual(check(bundle((p) => writeFileSync(join(p, "bin/sagebrush-agent.mjs"), "process.exit(0);\n")), "full").status, 0, "no usage");
  assert.notEqual(check(bundle((p) => rmSync(join(p, "scripts/user-install.sh"))), "full").status, 0, "no installer");
  assert.notEqual(check(bundle(), "full", "v1.2.4").status, 0, "another version");
  assert.equal(check(bundle(), "tiny").status, 2, "a bad flavor");
  assert.notEqual(check(bundle((p) => writeFileSync(join(p, "lib/claude-cli.mjs"), "export const NOT_INSTALLED_TEXT = 'x';\nexport const claudeBinary = () => '/bin/claude';\nexport const claudeVersionProblem = () => null;\n")), "pod").status, 0, "a pod that finds a Claude Code");
});

test("the pod flavor: an @anthropic-ai package anywhere in it fails the check; the full flavor may hold one", { skip: process.platform === "win32" }, () => {
  for (const at of ["node_modules/@anthropic-ai/claude-agent-sdk", "node_modules/dep/node_modules/@anthropic-ai/sdk"]) {
    const b = bundle((p) => { mkdirSync(join(p, at), { recursive: true }); writeFileSync(join(p, at, "package.json"), "{}"); });
    const r = check(b, "pod");
    assert.equal(r.status, 1, at);
    assert.match(r.stderr, /the pod bundle holds .*@anthropic-ai/, at);
    assert.equal(check(b, "full").status, 0, at);
  }
});

test("review round 3: by a relative path too; a CLI that prints its usage and then crashes; a dependency only an ancestor directory has; an inherited tar exclusion", { skip: process.platform === "win32" }, () => {
  const b = bundle();
  const { dirname: dn, basename: bn } = { dirname: (p) => p.slice(0, p.lastIndexOf("/")), basename: (p) => p.slice(p.lastIndexOf("/") + 1) };
  const rel = checkIn(dn(b), {}, bn(b), "pod");
  assert.equal(rel.status, 0, rel.stderr);
  // (usage printed, then a crash: exit 1, not 2)
  assert.notEqual(check(bundle((p) => writeFileSync(join(p, "bin/sagebrush-agent.mjs"), "console.error('usage: sagebrush-agent host run'); process.exit(1);\n")), "full").status, 0, "usage then crash");
  // (the bundle lacks dep; the directory it's extracted under has one: refused, never taken from there)
  const above = tmpDir("sb-bundle-check-above-");
  mkdirSync(join(above, "node_modules/dep"), { recursive: true });
  writeFileSync(join(above, "node_modules/dep/package.json"), JSON.stringify({ name: "dep", version: "1.0.0", main: "index.js" }));
  writeFileSync(join(above, "node_modules/dep/index.js"), "module.exports = 1;\n");
  const lacking = bundle((p) => rmSync(join(p, "node_modules/dep"), { recursive: true }));
  const r = checkIn(above, { RUNNER_TEMP: above }, lacking, "full");
  assert.notEqual(r.status, 0, "a dependency from an ancestor");
  // (an @anthropic-ai package in a pod bundle, with TAR_OPTIONS set to leave it out of the extraction: still found)
  const sdk = bundle((p) => { mkdirSync(join(p, "node_modules/@anthropic-ai/sdk"), { recursive: true }); writeFileSync(join(p, "node_modules/@anthropic-ai/sdk/package.json"), "{}"); });
  assert.equal(checkIn(process.cwd(), { TAR_OPTIONS: "--exclude=@anthropic-ai" }, sdk, "pod").status, 1);
  // (extracted under a path with a space: the bundle's own dependency is still inside it)
  const spaced = join(tmpDir("sb-bundle-check-"), "a dir");
  mkdirSync(spaced, { recursive: true });
  const sp = checkIn(spaced, { RUNNER_TEMP: spaced }, b, "pod");
  assert.equal(sp.status, 0, sp.stderr);
});
