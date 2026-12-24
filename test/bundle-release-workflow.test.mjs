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

test("each job refuses a tag that isn't a version, before anything (the case exits)", () => {
  // (the whole line: attach's package-name case ends the same way, so the suffix alone would match it)
  const refuse = 'case $TAG in v[0-9]*) ;; *) echo "not a version tag: $TAG" >&2; exit 1 ;; esac';
  for (const j of ["build", "engine", "attach"]) assert.ok(code(job(j)).indexOf(refuse) >= 0, j);
});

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
  assert.match(a, /\n    needs: \[build, engine\]\n/);
  assert.match(a, /\n    permissions:\n      contents: write\n    steps:/);
  assert.doesNotMatch(code(a), /actions\/checkout|scripts\/|\bnode\b|\bnpm\b|--clobber/);
  // (all four sha256s checked against their build jobs' outputs, before any is uploaded)
  assert.match(a, /\n          WANT: \$\{\{ needs\.build\.outputs\.sha256 \}\}\n          WANT_POD: \$\{\{ needs\.build\.outputs\.pod_sha256 \}\}\n          WANT_AGENT: \$\{\{ needs\.build\.outputs\.agent_sha256 \}\}\n          WANT_ENGINE: \$\{\{ needs\.engine\.outputs\.sha256 \}\}\n/);
  assert.ok(a.includes('for pair in "sagebrush-agent-bundle-linux-x64.tgz $WANT" "sagebrush-agent-pod-bundle-linux-x64.tgz $WANT_POD" "$AGENT $WANT_AGENT" "sagebrush-agent-backup $WANT_ENGINE"; do'));
  const check = a.indexOf('[ "$got" = "$want" ]');
  const ca = code(a);
  assert.ok(ca.includes(`case $RELEASE_ID in *[!0-9]*|'') echo "no release id" >&2; exit 1 ;; esac`), "a release id is digits");
  assert.ok(ca.includes(`case $want in *[!0-9a-f]*|'') echo "no sha256 from build for $name" >&2; exit 1 ;; esac`), "an empty or non-hex output is refused");
  assert.ok(ca.includes(`case $AGENT in *[!0-9A-Za-z.-]*) echo "not a version tag: $TAG" >&2; exit 1 ;; esac`), "the package name's characters");
  assert.ok(ca.indexOf("case $want in") < check && check >= 0, "the output's shape before the compare");
  // (review 2 at b056ba2, 3: to the event's release by its id, never by tag)
  const upload = a.indexOf('"https://uploads.github.com/repos/$GITHUB_REPOSITORY/releases/$RELEASE_ID/assets?name=$name"');
  assert.ok(check >= 0 && upload > check, "the sha256 checks come before any upload");
  assert.ok(a.includes('for name in sagebrush-agent-bundle-linux-x64.tgz sagebrush-agent-pod-bundle-linux-x64.tgz "$AGENT" sagebrush-agent-backup; do'), "all four uploaded");
  // (the release must name the commit built, by its full sha, before anything is checked or uploaded)
  // (the whole guard, its exit included: without it the step would go on to upload)
  const target = code(a).indexOf('[ "$TARGET" = "$SHA" ] || { echo "the release\'s target is $TARGET, not the commit built ($SHA)" >&2; exit 1; }');
  assert.ok(target >= 0 && target < check, "the release's target is checked first");
  assert.match(a, /\n          TARGET: \$\{\{ github\.event\.release\.target_commitish \}\}\n          SHA: \$\{\{ github\.sha \}\}\n/);
  // (the package's name from the tag, a version tag only)
  assert.ok(a.indexOf("AGENT=sagebrush-agent-${TAG#v}.tgz") > a.indexOf('case $TAG in v[0-9]*) ;; *) echo "not a version tag: $TAG" >&2; exit 1 ;; esac'));
  // (security review N1 on the pod flavor: a rerun accepts an asset already there only with these bytes, then goes on)
  const have = a.indexOf('have=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases/$RELEASE_ID/assets"');
  const same = a.indexOf('|| { echo "$name is already on release $RELEASE_ID with other bytes" >&2; exit 1; }');
  // (the comparison itself, right before its refusal: the bytes already there against these)
  const cmpHave = a.indexOf(`[ "$(sha256sum "$RUNNER_TEMP/have.tgz" | cut -d' ' -f1)" = "$(sha256sum "$f" | cut -d' ' -f1)" ] \\\n                || { echo "$name is already on release`);
  assert.ok(cmpHave > have && cmpHave < same, "the existing asset's bytes are compared, then refused on a difference");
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

test("the agent's npm package: packed twice from the two directories, compared, named by the tag's version, its sha256 an output", () => {
  const b = code(job("build"));
  const a = b.indexOf('name=$(cd "$RUNNER_TEMP/a" && scripts/agent-pack.sh "$RUNNER_TEMP/pack-a")');
  const b2 = b.indexOf('[ "$(cd "$RUNNER_TEMP/b" && scripts/agent-pack.sh "$RUNNER_TEMP/pack-b")" = "$name" ]');
  const cmp = b.indexOf('cmp "$RUNNER_TEMP/pack-a/$name" "$RUNNER_TEMP/pack-b/$name"');
  assert.ok(a >= 0 && b2 > a && cmp > b2 && cmp < b.indexOf("actions/upload-artifact"), "two packs compared before the upload");
  assert.ok(b.includes('[ "$name" = "sagebrush-agent-$VERSION.tgz" ]'));
  assert.match(job("build"), /\n      agent_sha256: \$\{\{ steps\.bundle\.outputs\.agent_sha256 \}\}\n/);
  // (the packer: no scripts, no user or global npm config, the version checked before anything)
  const pack = fs.readFileSync(new URL("../scripts/agent-pack.sh", import.meta.url), "utf8");
  assert.ok(pack.includes("--ignore-scripts") && pack.includes('npm_config_userconfig="$work/npmrc-user"'));
  assert.ok(pack.indexOf("VERSION is not a version") < pack.indexOf("git archive --format=tar HEAD"));
});

test("engine: read-only, the event's commit on main, built twice and compared, exactly the commit's pin, before the upload", () => {
  const e = job("engine");
  assert.match(e, /\n    permissions:\n      contents: read\n    outputs:/);
  assert.match(e, /persist-credentials: false/);
  assert.match(e, /\n          ref: \$\{\{ github\.sha \}\}\n/);
  const c = code(e);
  const onMain = c.indexOf('git merge-base --is-ancestor HEAD origin/main ||'), moved = c.indexOf('[ "$now" = "$SHA" ] ||'), head = c.indexOf('[ "$(git rev-parse HEAD)" = "$SHA" ] ||');
  const build = c.indexOf('scripts/backup-build.sh "$RUNNER_TEMP/backup-1"');
  assert.ok(onMain >= 0 && moved >= 0 && head >= 0 && build > onMain && build > moved && build > head, "the commit checks come before the build");
  assert.ok(c.includes('(cd "$RUNNER_TEMP/bb/c" && scripts/backup-build.sh "$RUNNER_TEMP/backup-2")'));
  const cmp = c.indexOf('cmp "$RUNNER_TEMP/backup-1" "$RUNNER_TEMP/backup-2"');
  const pinLine = `printf '%s  sagebrush-agent-backup\\n' "$got" | cmp -s - lib/fleet/host/backup.sha256 || { echo "the engine's sha256 $got isn't exactly the commit's pin line" >&2; exit 1; }`;
  const pin = c.indexOf(pinLine);
  assert.ok(cmp > build && pin > cmp && pin < c.indexOf("actions/upload-artifact"), "compared, then held to the pin, before the upload");
  assert.ok(c.includes('scripts/backup-static-check-test.sh "$RUNNER_TEMP/backup-1"'));
  // (the same recipe as CI's backup-release job)
  const ci = fs.readFileSync(new URL("../.github/workflows/test.yml", import.meta.url), "utf8");
  for (const l of ["rustup toolchain install 1.99.0 --profile minimal && rustup default 1.99.0", "sudo scripts/pin-binutils.sh", "sudo scripts/pin-gcc.sh", "cargo fetch --locked --manifest-path backup/Cargo.toml"]) {
    assert.ok(ci.includes(l) && c.includes(l), l);
  }
  assert.match(e, /\n      sha256: \$\{\{ steps\.engine\.outputs\.sha256 \}\}\n/);
  for (const run of e.split(/\n      - /).filter((s) => /run: \|/.test(s))) assert.doesNotMatch(run.slice(run.indexOf("run: |")), /\$\{\{/);
});

test("agent-pack.sh: VERSION is SemVer as written, refused before anything is packed", { skip: process.platform === "win32" }, () => {
  const script = new URL("../scripts/agent-pack.sh", import.meta.url).pathname;
  const cwd = tmpDir("sb-pack-version-");
  const run = (v) => spawnSync("sh", [script, cwd], { cwd, encoding: "utf8", env: { ...process.env, VERSION: v } });
  for (const v of ["", "00.8.19", "0.8.19-dev.0123456", "0.8.19+build.5", "0.8", "v0.8.19", "0.8.19-", "0.8.19-dev..1", "0.8.19\n1.0.0", "0.8.19 x", "0.8.19/1"]) {
    const r = run(v);
    assert.equal(r.status, 1, JSON.stringify(v));
    assert.match(r.stderr, /^agent-pack: VERSION is not a version: /, JSON.stringify(v));
  }
  for (const v of ["0.8.19", "0.8.19-dev.b12156e", "1.0.0-rc.1", "10.20.30-x-y.0"]) assert.doesNotMatch(run(v).stderr, /not a version/, v);
});

/** A temp git repository with a package.json, and a stub npm first on PATH whose pack obeys `mode` (a file beside it:
 *  the script runs npm under env -i). Returns { repo, out, log, run(mode, version) }. */
function packRig() {
  const root = tmpDir("sb-pack-rig-"), repo = `${root}/repo`, bin = `${root}/bin`, out = `${root}/out`, log = `${root}/npm.log`;
  for (const d of [repo, bin, out]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(`${repo}/package.json`, JSON.stringify({ name: "sagebrush-agent", version: "0.0.1" }));
  fs.writeFileSync(`${repo}/a.txt`, "a\n");
  const git = (...a) => assert.equal(spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...a], { cwd: repo }).status, 0, a.join(" "));
  git("init", "-q"); git("add", "."); git("commit", "-qm", "x");
  fs.writeFileSync(`${bin}/npm`, `#!/bin/sh
here=$(dirname "$0")
{ echo "ARGS $*"; echo "GLOBAL $npm_config_globalconfig $(wc -c < "$npm_config_globalconfig")"; echo "USER $npm_config_userconfig $(wc -c < "$npm_config_userconfig")"; } >> "${log}"
for a in "$@"; do [ "$a" = pack ] && pack=1; [ "$a" = version ] && exit 0; done
[ -n "\${pack:-}" ] || exit 0
while [ $# -gt 0 ]; do [ "$1" = --pack-destination ] && dest=$2; shift; done
mode=$(cat "$here/mode")
[ "$mode" = none ] && exit 0
v=$(cat "$here/want"); [ "$mode" = other ] && v=9.9.9
mkdir -p "$here/p/package" && printf '{"name":"sagebrush-agent","version":"%s"}' "$v" > "$here/p/package/package.json"
tar -czf "$dest/sagebrush-agent-$(cat "$here/want").tgz" -C "$here/p" package
`, { mode: 0o755 });
  const run = (mode, version) => {
    fs.writeFileSync(`${bin}/mode`, mode); fs.writeFileSync(`${bin}/want`, version);
    return spawnSync("sh", [new URL("../scripts/agent-pack.sh", import.meta.url).pathname, out], { cwd: repo, encoding: "utf8", env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, VERSION: version } });
  };
  return { repo, out, log, run };
}

test("agent-pack.sh: packs with no scripts and empty npm configs, reads the version back, refuses a dirty checkout or a missing pack", { skip: process.platform === "win32" }, () => {
  const r = packRig();
  const good = r.run("good", "1.2.3-dev.abc");
  assert.equal(good.status, 0, good.stderr);
  assert.equal(good.stdout.trim(), "sagebrush-agent-1.2.3-dev.abc.tgz");
  assert.ok(fs.existsSync(`${r.out}/sagebrush-agent-1.2.3-dev.abc.tgz`));
  const log = fs.readFileSync(r.log, "utf8").trim().split("\n");
  const args = log.filter((l) => l.startsWith("ARGS "));
  assert.ok(args.length >= 2 && args.every((l) => / --ignore-scripts( |$)/.test(l) && l.includes("--registry=https://registry.npmjs.org/")), log.join("\n"));
  for (const l of log.filter((x) => /^(GLOBAL|USER) /.test(x))) assert.match(l, /^(GLOBAL|USER) \/\S+ 0$/, "each npm config is a named, empty file");
  const other = r.run("other", "1.2.4");
  assert.equal(other.status, 1); assert.match(other.stderr, /agent-pack: the packed version is 9\.9\.9, not 1\.2\.4/);
  const none = r.run("none", "1.2.5");
  assert.equal(none.status, 1); assert.match(none.stderr, /agent-pack: npm pack made no sagebrush-agent-1\.2\.5\.tgz/);
  fs.appendFileSync(`${r.repo}/a.txt`, "changed\n");
  const dirty = r.run("good", "1.2.6");
  assert.equal(dirty.status, 1); assert.match(dirty.stderr, /agent-pack: the checkout has changes/);
  assert.ok(!fs.existsSync(`${r.out}/sagebrush-agent-1.2.6.tgz`));
});

test("engine: the pin is compared byte for byte, as the installer reads it (two newlines, a NUL, a missing newline: refused)", { skip: process.platform === "win32" }, () => {
  const e = code(job("engine"));
  const line = e.split("\n").map((l) => l.trim()).find((l) => l.includes("cmp -s - lib/fleet/host/backup.sha256"));
  assert.ok(line, "the pin check is found");
  const got = "a".repeat(64);
  const run = (bytes) => {
    const dir = tmpDir("sb-engine-pin-");
    fs.mkdirSync(`${dir}/lib/fleet/host`, { recursive: true });
    fs.writeFileSync(`${dir}/lib/fleet/host/backup.sha256`, bytes);
    return spawnSync("sh", ["-c", line], { cwd: dir, encoding: "utf8", env: { ...process.env, got } }).status;
  };
  const good = Buffer.from(`${got}  sagebrush-agent-backup\n`);
  assert.equal(run(good), 0, "the exact pin line passes");
  assert.notEqual(run(Buffer.concat([good, Buffer.from("\n")])), 0, "two trailing newlines");
  assert.notEqual(run(Buffer.from(`${got}  sagebrush-agent-backup\0\n`)), 0, "a NUL before the newline");
  assert.notEqual(run(Buffer.from(`${got}  sagebrush-agent-backup`)), 0, "no newline");
  assert.notEqual(run(Buffer.from(`${"b".repeat(64)}  sagebrush-agent-backup\n`)), 0, "another sha");
});

test("attach: the release-target guard stops the step (target main, or another sha): nothing after it runs", { skip: process.platform === "win32" }, () => {
  const a = code(job("attach"));
  const line = a.split("\n").map((l) => l.trim()).find((l) => l.startsWith('[ "$TARGET" = "$SHA" ]'));
  assert.ok(line, "the guard is found");
  const sha = "c".repeat(40);
  const run = (target) => spawnSync("sh", ["-c", `${line}\necho AFTER`], { encoding: "utf8", env: { ...process.env, TARGET: target, SHA: sha } });
  for (const t of ["main", "master", "d".repeat(40), ""]) {
    const r = run(t);
    assert.equal(r.status, 1, t); assert.doesNotMatch(r.stdout, /AFTER/, `nothing after the guard runs (${t || "empty"})`);
  }
  assert.match(run(sha).stdout, /AFTER/, "the built sha passes");
});
