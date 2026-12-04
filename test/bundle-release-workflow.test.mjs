// .github/workflows/bundle-release.yml, the bundle's release workflow (the boot-install plan's A2), held to the shape the
// security review set: release-published only; no permissions at the top; a read-only build job that refuses a tag not
// on main before it builds anything; a write job with no checkout that only checks and attaches the artifact.

import assert from "node:assert/strict";
import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { tmpDir } from "./tmp-dirs.mjs";

// (line ends as LF whatever the checkout made them: Windows checks out CRLF)
const text = fs.readFileSync(new URL("../.github/workflows/bundle-release.yml", import.meta.url), "utf8").replace(/\r\n/g, "\n");
const lines = text.split("\n");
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
  const firstBuild = b.indexOf("scripts/bundle.sh");
  assert.ok(onMain >= 0 && firstBuild >= 0 && onMain < firstBuild, "the main check comes before any build");
  // (review 2 at b056ba2, 2: the event's commit is what's built, and a tag that moved since is refused, before any build)
  const head = b.indexOf('[ "$(git rev-parse HEAD)" = "$SHA" ] ||');
  const moved = b.indexOf('[ "$now" = "$SHA" ] || { echo "the tag $TAG moved');
  assert.ok(head >= 0 && moved >= 0 && head < firstBuild && moved < firstBuild, "the commit and tag checks come before any build");
  assert.match(b, /\n          SHA: \$\{\{ github\.sha \}\}\n/);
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
  // (review 2 at b056ba2, 3: to the event's release by its id, never by tag)
  const upload = a.indexOf('"https://uploads.github.com/repos/$GITHUB_REPOSITORY/releases/$RELEASE_ID/assets?name=sagebrush-agent-bundle-linux-x64.tgz"');
  assert.ok(check >= 0 && upload > check, "the sha256 check comes before the upload");
  assert.match(a, /\n          RELEASE_ID: \$\{\{ github\.event\.release\.id \}\}\n/);
  assert.doesNotMatch(code(a), /gh release upload/);
  assert.ok(a.indexOf('[ "$size" = "$(stat -c %s "$f")" ]') > upload, "the uploaded size is checked");
});

test("the build checks out the event's own commit, and every action is pinned by its commit", () => {
  // (dropped, the job would build whatever the event's default ref is, and attach it under the tag's version)
  assert.match(job("build"), /\n          ref: \$\{\{ github\.sha \}\}\n/);
  const uses = [...code(text).matchAll(/uses: (\S+)/g)].map((m) => m[1]);
  assert.ok(uses.length >= 4, "the actions are found");
  for (const u of uses) assert.match(u, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/, u);
});

test("the smoke step: the stamped version against the tag, every dependency imported, the CLI's usage, the installer present", () => {
  const smoke = job("build").split(/\n      - /).find((s) => s.includes("--input-type=module"));
  assert.ok(smoke, "the smoke step");
  for (const s of ['if (`v${pkg.version}` !== process.argv[1]) throw', "for (const d of Object.keys(pkg.dependencies ?? {})) await import(d);",
    'case $usage in "usage: sagebrush-agent host "*) ;; *) echo "no usage: $usage" >&2; exit 1 ;; esac', "test -f scripts/user-install.sh"]) {
    assert.ok(code(smoke).includes(s), s);
  }
  assert.ok(job("build").indexOf("--input-type=module") < job("build").indexOf("actions/upload-artifact"), "before the upload");
});

test("bundle.sh: VERSION is SemVer as written (no leading zero, no build metadata), refused before anything is built", { skip: process.platform === "win32" }, () => {
  const script = new URL("../scripts/bundle.sh", import.meta.url).pathname;
  // (run outside any checkout: a good VERSION gets past the check and fails later, at git, never as "not a version")
  const cwd = tmpDir("sb-bundle-version-");
  const run = (v) => spawnSync("sh", [script, "out.tgz"], { cwd, encoding: "utf8", env: { ...process.env, VERSION: v } });
  for (const v of ["00.8.19", "0.8.19-dev.0123456", "0.8.19+build.5", "0.8", "v0.8.19", "0.8.19-", "0.8.19-dev..1", "0.8.19\n1.0.0"]) {
    const r = run(v);
    assert.equal(r.status, 1, v);
    assert.match(r.stderr, /^bundle: VERSION is not a version: /, v);
  }
  for (const v of ["0.8.19", "0.8.19-dev.b12156e", "1.0.0-rc.1", "0.8.19-dev.0a1", "10.20.30-x-y.0"]) {
    assert.doesNotMatch(run(v).stderr, /not a version/, v);
  }
});
