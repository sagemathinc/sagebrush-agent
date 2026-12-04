// .github/workflows/bundle-release.yml, the bundle's release workflow (the boot-install plan's A2), held to the shape the
// security review set: release-published only; no permissions at the top; a read-only build job that refuses a tag not
// on main before it builds anything; a write job with no checkout that only checks and attaches the artifact.

import assert from "node:assert/strict";
import fs from "node:fs";
import { test } from "node:test";

const text = fs.readFileSync(new URL("../.github/workflows/bundle-release.yml", import.meta.url), "utf8");
const lines = text.split(/\r?\n/);
/** What runs: the workflow with its comment lines dropped. */
const code = (s) => s.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
/** The lines under one job (from its `  name:` line to the next job's). */
const job = (name) => {
  const i = lines.findIndex((l) => l === `  ${name}:`);
  assert.ok(i >= 0, `job ${name}`);
  const j = lines.findIndex((l, k) => k > i && /^  [A-Za-z0-9_-]+:\s*$/.test(l));
  return `\n${lines.slice(i + 1, j < 0 ? undefined : j).join("\n")}`;
};

test("triggered by a published release only, with no permissions at the top", () => {
  const on = text.slice(text.indexOf("\non:"), text.indexOf("\npermissions:"));
  assert.match(on, /^\non:\n  release:\n    types: \[published\]\n$/);
  assert.match(text, /\npermissions: \{\}\n/);
  assert.doesNotMatch(code(text), /pull_request|workflow_run|id-token|secrets\./);
});

test("build: read-only, no credentials kept, and the tag's commit must be on main before anything is built", () => {
  const b = job("build");
  assert.match(b, /\n    permissions:\n      contents: read\n    outputs:/);
  assert.match(b, /persist-credentials: false/);
  assert.match(b, /fetch-depth: 0/);
  const onMain = b.indexOf('git merge-base --is-ancestor HEAD origin/main || { echo "the tag $TAG isn\'t on main" >&2; exit 1; }');
  const firstBuild = b.indexOf("scripts/bundle-build.sh");
  assert.ok(onMain >= 0 && firstBuild >= 0 && onMain < firstBuild, "the main check comes before any build");
  assert.match(b, /cmp "\$RUNNER_TEMP\/bundle-a\.tgz" "\$RUNNER_TEMP\/bundle-b\.tgz"/);
  // (the tag reaches the shell through env only, never as ${{ }} inside a script)
  for (const run of b.split(/\n      - /).filter((s) => /run: \|/.test(s))) assert.doesNotMatch(run.slice(run.indexOf("run: |")), /\$\{\{/);
});

test("attach: write only, no checkout, runs nothing from the repository, checks the sha256 first, never replaces an asset", () => {
  const a = job("attach");
  assert.match(a, /\n    needs: build\n/);
  assert.match(a, /\n    permissions:\n      contents: write\n    steps:/);
  assert.doesNotMatch(code(a), /actions\/checkout|scripts\/|\bnode\b|\bnpm\b|--clobber/);
  const check = a.indexOf('[ "$got" = "$WANT" ]');
  const upload = a.indexOf('gh release upload "$TAG" "$f"');
  assert.ok(check >= 0 && upload > check, "the sha256 check comes before the upload");
});

test("the build checks out the release's own tag, and every action is pinned by its commit", () => {
  // (dropped, the job would build whatever the event's default ref is, and attach it under the tag's version)
  assert.match(job("build"), /\n          ref: \$\{\{ github\.event\.release\.tag_name \}\}\n/);
  const uses = [...code(text).matchAll(/uses: (\S+)/g)].map((m) => m[1]);
  assert.ok(uses.length >= 4, "the actions are found");
  for (const u of uses) assert.match(u, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/, u);
});
