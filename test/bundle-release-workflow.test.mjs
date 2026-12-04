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
  // (both bundles' sha256s checked against build's outputs, before either is uploaded)
  assert.match(a, /\n          WANT: \$\{\{ needs\.build\.outputs\.sha256 \}\}\n          WANT_POD: \$\{\{ needs\.build\.outputs\.pod_sha256 \}\}\n/);
  assert.ok(a.includes('for pair in "sagebrush-agent-bundle-linux-x64.tgz $WANT" "sagebrush-agent-pod-bundle-linux-x64.tgz $WANT_POD"; do'));
  const check = a.indexOf('[ "$got" = "$want" ]');
  // (review 2 at b056ba2, 3: to the event's release by its id, never by tag)
  const upload = a.indexOf('"https://uploads.github.com/repos/$GITHUB_REPOSITORY/releases/$RELEASE_ID/assets?name=$name"');
  assert.ok(check >= 0 && upload > check, "the sha256 checks come before any upload");
  assert.ok(a.includes("for name in sagebrush-agent-bundle-linux-x64.tgz sagebrush-agent-pod-bundle-linux-x64.tgz; do"), "both uploaded");
  // (security review N1 on the pod flavor: a rerun accepts an asset already there only with these bytes, then goes on)
  const have = a.indexOf('have=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases/$RELEASE_ID/assets"');
  const same = a.indexOf('|| { echo "$name is already on release $RELEASE_ID with other bytes" >&2; exit 1; }');
  assert.ok(have >= 0 && same > have && upload > same, "an existing asset is compared before the upload is tried");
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

test("both flavors built twice and compared, each smoke-checked with the tag before the upload, each sha256 an output", () => {
  const b = code(job("build"));
  assert.ok(b.includes("for flavor in full pod; do"));
  assert.ok(b.includes('(cd "$RUNNER_TEMP/a" && FLAVOR=$flavor scripts/bundle.sh "$RUNNER_TEMP/bundle-a.tgz")'));
  assert.ok(b.includes('(cd "$RUNNER_TEMP/b" && FLAVOR=$flavor scripts/bundle.sh "$RUNNER_TEMP/bundle-b.tgz")'));
  const smoke = b.indexOf('scripts/bundle-check.sh "$RUNNER_TEMP/out/$name" "$flavor" "$TAG"');
  assert.ok(smoke >= 0 && smoke < b.indexOf("actions/upload-artifact"), "the smoke check, with the tag, before the upload");
  assert.match(job("build"), /\n      sha256: \$\{\{ steps\.bundle\.outputs\.sha256 \}\}\n      pod_sha256: \$\{\{ steps\.bundle\.outputs\.pod_sha256 \}\}\n/);
  // (CI's bundle job: the same two flavors, the same check, both artifacts)
  const ci = fs.readFileSync(new URL("../.github/workflows/test.yml", import.meta.url), "utf8").replace(/\r\n/g, "\n");
  assert.ok(ci.includes('scripts/bundle-check.sh "$RUNNER_TEMP/out/$name" "$flavor"'));
  assert.ok(ci.includes("for flavor in full pod; do"));
  for (const n of ["sagebrush-agent-bundle-linux-x64", "sagebrush-agent-pod-bundle-linux-x64"]) assert.ok(ci.includes(`name: ${n}\n`), n);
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
