// CI's gate on the slow jobs (scripts/ci-changes.mjs): the decision over this checkout's real import closures, and
// the CLI against throwaway git repositories (renames as a delete plus an add, unquoted non-ASCII names, a link).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { JOBS, affected, importClosure, loadsOf } from "../scripts/ci-changes.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SCRIPT = fileURLToPath(new URL("../scripts/ci-changes.mjs", import.meta.url));

// (this checkout's modules, read from disk: no git needed for the decision rows)
const code = new Map();
const walk = (d) => {
  for (const e of fs.readdirSync(join(ROOT, d), { withFileTypes: true })) {
    const p = `${d}/${e.name}`;
    if (e.isDirectory()) walk(p);
    else if (/\.(mjs|cjs|js)$/.test(e.name)) code.set(p, fs.readFileSync(join(ROOT, p), "utf8"));
  }
};
for (const d of ["lib", "bin", "test", "scripts"]) walk(d);
for (const e of fs.readdirSync(ROOT)) if (/\.(mjs|cjs|js)$/.test(e)) code.set(e, fs.readFileSync(join(ROOT, e), "utf8")); // (root-level modules too)
const closure = importClosure(code);
const decide = (...paths) => affected(paths, { importClosure: closure });
const only = (...on) => Object.fromEntries(JOBS.map((k) => [k, on.includes(k)]));
const ALL = only(...JOBS);

test("the Rust crates embed test/fixtures files: a fixture alone runs backup and launcher", () => {
  const r = decide("test/fixtures/listing-corpus.json");
  assert.equal(r.backup, true);
  assert.equal(r.launcher, true);
});

test("seccomp-policy: its fixtures and the generator's imports run it", () => {
  assert.equal(decide("test/fixtures/seccomp/x86_64-numbers.txt").seccomp, true);
  assert.ok(closure.seccomp.files.has("lib/fleet/host/seccomp-policy.mjs"));
  assert.deepEqual(decide("lib/fleet/host/seccomp-policy.mjs"), only("launcher", "seccomp", "fleet"));
});

test("fleet-node22: the data its tests read and the modules they import run it", () => {
  assert.equal(decide("test/canon-fixtures.json").fleet, true);
  assert.equal(decide("lib/tags.mjs").fleet, true);
  assert.equal(decide("lib/canon.mjs").fleet, true);
  // (the TESTS review's gap (a): the scripts its tests import)
  assert.equal(decide("scripts/fleet-browser-permissions.mjs").fleet, true);
  assert.equal(decide("scripts/seccomp-policy.mjs").fleet, true);
});

test("the binutils and gcc pins (scripts/pin-*.sh) run backup and launcher, whose steps install them", () => {
  for (const f of ["pin-binutils", "pin-gcc", "pin-debs"]) {
    const r = decide(`scripts/${f}.sh`);
    assert.equal(r.backup, true, f);
    assert.equal(r.launcher, true, f);
  }
});

test("a rename is a delete and an add: out of backup/ runs backup and launcher; out of .github/ runs everything", () => {
  const r = decide("backup/sample.rs", "docs/sample.rs");
  assert.equal(r.backup, true);
  assert.equal(r.launcher, true);
  assert.deepEqual(decide(".github/workflows/old.yml", "docs/old.yml"), ALL);
});

test("a non-ASCII path under .github/ runs everything", () => {
  assert.deepEqual(decide(".github/café.yml"), ALL);
});

test("the gate itself, and the dependency files, run everything", () => {
  for (const p of ["scripts/ci-changes.mjs", "test/ci-changes.test.mjs", "package.json", "package-lock.json", "npm-shrinkwrap.json"]) {
    assert.deepEqual(decide(p), ALL, p);
  }
});

test("a lib/ module outside every slow job's closure runs none of the Rust jobs", () => {
  for (const j of ["backup", "launcher", "seccomp"]) assert.ok(!closure[j].files.has("lib/agent-log/journal.mjs"), j);
  // (fleet-node22 runs it: test/fleet-paths.test.mjs imports lib/fleet/ by a computed path, so all of lib/ is its input)
  assert.equal(closure.fleet.libWide, true);
  assert.deepEqual(decide("lib/agent-log/journal.mjs"), only("fleet"));
});

test("a docs-only change runs no slow job; an unknown path runs every one", () => {
  assert.deepEqual(decide("README.md"), only());
  assert.deepEqual(decide("CHANGELOG.md", "LICENSE-MIT"), only());
  assert.deepEqual(decide("new-dir/x.txt"), ALL);
  assert.deepEqual(decide(".gitattributes"), ALL);
});

test("each job's own files, and a test module none imports", () => {
  assert.deepEqual(decide("launcher/src/main.rs"), only("launcher", "fleet"));
  assert.deepEqual(decide("backup/src/main.rs"), only("backup", "launcher", "fleet"));
  assert.deepEqual(decide("python/tests/test_rules.py"), only("python", "fleet"));
  assert.deepEqual(decide("scripts/seccomp-policy-ci.sh"), only("seccomp", "launcher", "fleet")); // (the launcher's scripts name it)
  assert.deepEqual(decide("schema/fleet/agent-seccomp-policy.json"), ALL);
  assert.deepEqual(decide("lib/claude-pin.json"), only("backup", "launcher", "seccomp", "fleet"));
  assert.deepEqual(decide("test/agent-log.test.mjs"), only("fleet")); // (fleet-node22 counts everything but the top-level docs)
  assert.deepEqual(decide("test/fleet-new.test.mjs"), only("fleet"));
  // (sb-cloud: its crate, and the backup sources it builds in; a change to cloud/ runs no other job but fleet-node22)
  assert.deepEqual(decide("cloud/src/main.rs"), only("cloud", "fleet"));
  assert.deepEqual(decide("cloud/tests/ci.sh"), only("cloud", "fleet"));
  assert.deepEqual(decide("backup/src/s3.rs"), only("backup", "launcher", "fleet", "cloud"));
  assert.deepEqual(decide("scripts/fetch-test-s3.sh"), only("backup", "fleet", "cloud"));
  assert.deepEqual(decide("scripts/backup-static-check.sh"), only("backup", "launcher", "fleet", "cloud"));
});

test("the closure lexer: comments and strings aren't imports; a non-literal import() is", () => {
  assert.deepEqual(loadsOf('import a from "./a.mjs";\nexport { b } from "./b.mjs";\nawait import("./c.mjs");\n'), { specs: ["./a.mjs", "./b.mjs", "./c.mjs"], dynamic: false });
  assert.deepEqual(loadsOf('// import(x)\nconst s = "import(x)"; const r = /import\\(/; const t = `${a}/import(${b})`;\n').dynamic, false);
  assert.equal(loadsOf("const m = await import(`./${name}.mjs`);\n").dynamic, true);
  assert.equal(loadsOf('const m = await import("./" + name);\n').dynamic, true);
  assert.throws(() => loadsOf('const s = "open\n'));
});

// ---- the CLI, against a throwaway repository -----------------------------------------------------------------------

const tmp = () => tmpDir("sb-ci-changes-");
function repo() {
  const dir = tmp();
  const cfg = join(tmp(), "gitconfig"); // (no user or system config: no signing, no hooks, no default branch noise)
  fs.writeFileSync(cfg, "");
  const env = { ...process.env, GIT_CONFIG_GLOBAL: cfg, GIT_CONFIG_NOSYSTEM: "1", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.invalid",
    GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.invalid" };
  const git = (...a) => execFileSync("git", a, { cwd: dir, env, encoding: "utf8" }).trim();
  const put = (p, text = "x\n") => { fs.mkdirSync(join(dir, p, ".."), { recursive: true }); fs.writeFileSync(join(dir, p), text); };
  const commit = () => { git("add", "-A"); git("-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "c"); return git("rev-parse", "HEAD"); };
  git("init", "-q");
  return { dir, git, put, commit };
}
function cli(cwd, env) {
  const out = join(tmp(), "out");
  const r = spawnSync(process.execPath, [SCRIPT], { cwd, env: { ...process.env, GITHUB_OUTPUT: out, ...env }, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  return Object.fromEntries(fs.readFileSync(out, "utf8").trim().split(/\r?\n/).map((l) => { const [k, v] = l.split("="); return [k, v === "true"]; }));
}

test("CLI: a rename out of backup/ counts the deleted path; a non-ASCII path is read whole", () => {
  const r = repo();
  r.put("backup/sample.rs");
  r.put("README.md");
  const base = r.commit();
  fs.mkdirSync(join(r.dir, "python"));
  r.git("mv", "backup/sample.rs", "python/sample.rs");
  const head = r.commit();
  assert.deepEqual(cli(r.dir, { EVENT: "pull_request", BASE: base, HEAD: head }), only("backup", "launcher", "python", "fleet"));
  r.put("python/café.txt");
  assert.deepEqual(cli(r.dir, { EVENT: "pull_request", BASE: head, HEAD: r.commit() }), only("python", "fleet"));
  r.put(".github/café.yml");
  const h3 = r.commit();
  assert.deepEqual(cli(r.dir, { EVENT: "pull_request", BASE: base, HEAD: h3 }), ALL);
  r.git("mv", ".github/café.yml", "README-2.md");
  assert.deepEqual(cli(r.dir, { EVENT: "pull_request", BASE: h3, HEAD: r.commit() }), ALL);
});

test("CLI: a link anywhere runs everything (the launcher job's installed tree refuses links)", () => {
  const r = repo();
  r.put("README.md");
  const base = r.commit();
  // (a link by the index, so the row runs where the file system can't make one)
  const blob = execFileSync("git", ["hash-object", "-w", "--stdin"], { cwd: r.dir, input: "README.md", encoding: "utf8" }).trim();
  r.git("update-index", "--add", "--cacheinfo", `120000,${blob},docs/link.md`);
  r.git("-c", "commit.gpgsign=false", "commit", "-q", "-m", "l");
  assert.deepEqual(cli(r.dir, { EVENT: "pull_request", BASE: base, HEAD: r.git("rev-parse", "HEAD") }), ALL);
});

test("CLI: a push, a git failure, or a missing commit runs everything", () => {
  const r = repo();
  r.put("README.md");
  const base = r.commit();
  assert.deepEqual(cli(r.dir, { EVENT: "push", BASE: "", HEAD: base }), ALL);
  assert.deepEqual(cli(r.dir, { EVENT: "pull_request", BASE: base, HEAD: "0".repeat(40) }), ALL);
  assert.deepEqual(cli(tmp(), { EVENT: "pull_request", BASE: base, HEAD: base }), ALL);
  assert.deepEqual(cli(r.dir, { EVENT: "pull_request", BASE: "", HEAD: "" }), ALL);
  assert.deepEqual(cli(r.dir, { EVENT: "pull_request", BASE: base, HEAD: base }), only());
});

/** Every job the change gate can skip, and the output it is gated on: ONE map, for every row below that reads test.yml. */
const GATED_JOBS = Object.freeze({ backup: "backup", "backup-release": "backup", launcher: "launcher", "seccomp-policy": "seccomp", "fleet-node22": "fleet", "fleet-python": "python", cloud: "cloud", "cloud-static": "cloud" });
/** A test.yml line without its comment: a whole-line comment, or a ` #` comment after the value. */
const uncommented = (line) => (/^\s*#/.test(line) ? "" : line.replace(/\s+#.*$/, ""));
/** The output a test.yml line gates on, in any spelling (needs.changes.outputs.X, needs.changes.outputs['X'],
 *  needs['changes']['outputs']['X'], or a mix), or null; what a comment says gates nothing. */
const gatedOn = (line) => {
  const seg = (name) => `(?:\\.${name}|\\[\\s*['"]${name}['"]\\s*\\])`;
  const m = new RegExp(`needs${seg("changes")}${seg("outputs")}(?:\\.([A-Za-z0-9_-]+)|\\[\\s*['"]([A-Za-z0-9_-]+)['"]\\s*\\])`).exec(uncommented(line));
  return m ? (m[1] ?? m[2]) : null;
};
/** test.yml's lines under one job (from its `  name:` line to the next job's). */
const jobLines = (yml, name) => {
  const i = yml.findIndex((l) => l === `  ${name}:`);
  if (i < 0) return [];
  const j = yml.findIndex((l, k) => k > i && /^  [A-Za-z0-9_-]+:\s*$/.test(l));
  return yml.slice(i + 1, j < 0 ? undefined : j);
};

test("every script a gated job's steps run (and every script those run) is an input of that job: OWN or its closure agrees with test.yml", () => {
  const yml = fs.readFileSync(join(ROOT, ".github/workflows/test.yml"), "utf8").split(/\r?\n/);
  const JOB = GATED_JOBS;
  const named = (text) => [...text.matchAll(/scripts\/[A-Za-z0-9._-]+/g)].map((m) => m[0]);
  let job = null, name = null;
  const found = Object.fromEntries(Object.values(JOB).map((k) => [k, new Set()]));
  for (const line of yml) {
    const head = /^  ([A-Za-z0-9_-]+):\s*$/.exec(line);
    if (head) { name = head[1]; job = JOB[name] ?? null; continue; }
    // (every job the gate can skip is one this row follows: a new gated job (a split, say) must be added to JOB)
    const gated = gatedOn(line);
    if (gated) assert.equal(job, gated, `${name}: gated on outputs.${gated} but not in GATED_JOBS`);
    // (a step's working-directory would make its bare script names relative to it, which this row doesn't follow:
    //  a gated job that uses one must change this row and the gate together)
    if (job) assert.ok(!/working-directory/.test(line), `${job}: a working-directory in a gated job (the gate's inputs need updating)`);
    if (job) for (const s of named(line)) found[job].add(s);
  }
  for (const [job, scripts] of Object.entries(found)) {
    assert.ok(!["backup", "launcher", "seccomp"].includes(job) || scripts.size > 0, `${job}: test.yml names no script (the parse is off)`);
    // (and what those scripts run, transitively: a shell script's scripts/<name>)
    const queue = [...scripts];
    while (queue.length) {
      const s = queue.shift();
      if (!fs.existsSync(join(ROOT, s))) continue;
      // (a shell script's comment lines name no script it runs: they're dropped before the scan)
      const src = fs.readFileSync(join(ROOT, s), "utf8");
      const body = /\.sh$/.test(s) ? src.split(/\r?\n/).filter((l) => !/^\s*#/.test(l)).join("\n") : src;
      for (const t of named(body)) if (!scripts.has(t)) { scripts.add(t); queue.push(t); }
    }
    for (const s of scripts) if (fs.existsSync(join(ROOT, s))) assert.equal(decide(s)[job], true, `${s} runs in ${job}, so a change to it must run ${job}`);
  }
});

test("CLI: the closure is the merge tree's: main adding an import of a file the PR changes runs the job", () => {
  const r = repo();
  r.put("scripts/seccomp-policy.mjs", "export const x = 1;\n");
  r.put("lib/other.mjs", "export const y = 1;\n");
  const base = r.commit();
  r.git("checkout", "-q", "-b", "pr");
  r.put("lib/other.mjs", "export const y = 2;\n");
  const head = r.commit();
  r.git("checkout", "-q", "-");
  r.put("scripts/seccomp-policy.mjs", 'import "../lib/other.mjs";\nexport const x = 1;\n');
  const main = r.commit();
  r.git("-c", "commit.gpgsign=false", "merge", "-q", "--no-edit", "-m", "m", "pr");
  const merge = r.git("rev-parse", "HEAD");
  assert.equal(cli(r.dir, { EVENT: "pull_request", BASE: main, HEAD: head }).seccomp, false, "(the head's closure alone misses it)");
  assert.equal(cli(r.dir, { EVENT: "pull_request", BASE: main, HEAD: head, MERGE: merge }).seccomp, true);
});

test("a .gitattributes anywhere runs everything (export-ignore or a filter changes what the jobs' archives hold)", () => {
  assert.deepEqual(decide("scripts/.gitattributes"), ALL);
  assert.deepEqual(decide(".gitattributes"), ALL);
});

test("the lexer decodes escapes as JavaScript does: an escaped specifier still names its module", () => {
  assert.deepEqual(loadsOf('import "./seccomp-\\u0070olicy.mjs";').specs, ["./seccomp-policy.mjs"]);
  assert.deepEqual(loadsOf('import "./a\\x2fb.mjs";').specs, ["./a/b.mjs"]);
  assert.deepEqual(loadsOf('import "./\\u{63}.mjs";').specs, ["./c.mjs"]);
});

test("fleet-node22's tests read files across the tree: a change under backup/, launcher/ or scripts/ runs it", () => {
  for (const p of ["backup/tests/gen-tmp-cases.json", "launcher/src/digest.rs", "scripts/backup-build.sh"]) assert.equal(decide(p).fleet, true, p);
  assert.equal(decide("README.md").fleet, false);
});

test("a %-escaped relative specifier resolves as Node resolves it (a URL): the decoded file is in the closure", () => {
  const c = importClosure(new Map([["scripts/seccomp-policy.mjs", 'import "./ci%2Dgate-probe.mjs";\n'], ["scripts/ci-gate-probe.mjs", ""]]));
  assert.ok(c.seccomp.files.has("scripts/ci-gate-probe.mjs"));
});

test("each slow job runs unless the gate ran and said false for THAT job (a failed gate or a missing output runs it)", () => {
  const yml = fs.readFileSync(join(ROOT, ".github/workflows/test.yml"), "utf8").split(/\r?\n/);
  const JOB = GATED_JOBS;
  const seen = {}, needs = {};
  let job = null;
  for (const line of yml) {
    const head = /^  ([A-Za-z0-9_-]+):\s*$/.exec(line);
    if (head) { job = head[1]; continue; }
    // (a job gated on any output, in either spelling, is one of GATED_JOBS: none is checked by half)
    const gated = gatedOn(line);
    if (gated) assert.ok(Object.hasOwn(JOB, job), `${job}: gated on outputs.${gated} but not in GATED_JOBS`);
    const m = /^    if: (.*)$/.exec(line);
    if (m && JOB[job]) seen[job] = m[1];
    const n = /^    needs: (.*)$/.exec(line);
    if (n && JOB[job]) needs[job] = n[1].trim();
  }
  for (const [name, key] of Object.entries(JOB)) {
    assert.equal(needs[name], "changes", `${name} needs the gate`);
    assert.equal(seen[name], `\${{ !cancelled() && (needs.changes.result != 'success' || needs.changes.outputs.${key} != 'false') }}`, `${name} is gated on its own output`);
  }
});

test("the backup jobs keep what they check: cargo-deny's download hashed against a literal before it's unpacked, and the prefix contract run against the release build", () => {
  const yml = fs.readFileSync(join(ROOT, ".github/workflows/test.yml"), "utf8").split(/\r?\n/);
  const backup = jobLines(yml, "backup").map(uncommented).join("\n");
  const at = (s) => backup.indexOf(s);
  const curl = at('-o "$RUNNER_TEMP/cargo-deny.tgz" https://github.com/EmbarkStudios/cargo-deny/releases/download/0.18.9/cargo-deny-0.18.9-x86_64-unknown-linux-musl.tar.gz');
  const check = /echo "[0-9a-f]{64}  \$RUNNER_TEMP\/cargo-deny\.tgz" \| sha256sum -c -/.exec(backup);
  const untar = at('tar -xzf "$RUNNER_TEMP/cargo-deny.tgz"');
  const deny = at("cargo deny --manifest-path backup/Cargo.toml");
  assert.ok(curl >= 0 && check && untar >= 0 && deny >= 0, "the download, its check, the unpack and the run are all there");
  assert.ok(curl < check.index && check.index < untar && untar < deny, "downloaded, checked, then unpacked, then run");
  const release = jobLines(yml, "backup-release").map(uncommented).join("\n");
  assert.match(release, /SB_TEST_BACKUP_BIN="\$RUNNER_TEMP\/backup-1" node scripts\/tmp-guard\.mjs -- node --test test\/fleet-host-prefix-contract\.test\.mjs/);
});

test("a relative specifier's URL query or fragment names the same file", () => {
  for (const s of ["./ci-gate-probe.mjs?mode=ci", "./ci-gate-probe.mjs#ci"]) {
    const c = importClosure(new Map([["scripts/seccomp-policy.mjs", `import "${s}";\n`], ["scripts/ci-gate-probe.mjs", ""]]));
    assert.ok(c.seccomp.files.has("scripts/ci-gate-probe.mjs"), s);
  }
});

test("CLI: a file main renamed that the PR edits counts under main's name too (the base tip to the merge tree)", () => {
  const r = repo();
  r.put("scripts/seccomp-policy.mjs", 'import "../lib/helper.mjs";\n');
  r.put("lib/helper.mjs", "export const y = 1;\n");
  const base = r.commit();
  r.git("checkout", "-q", "-b", "pr");
  r.put("lib/helper.mjs", "export const y = 2;\n");
  const head = r.commit();
  r.git("checkout", "-q", "-");
  r.git("mv", "lib/helper.mjs", "lib/helper2.mjs");
  r.put("scripts/seccomp-policy.mjs", 'import "../lib/helper2.mjs";\n');
  const main = r.commit();
  r.git("-c", "commit.gpgsign=false", "merge", "-q", "--no-edit", "-m", "m", "pr");
  const merge = r.git("rev-parse", "HEAD");
  assert.equal(r.git("show", `${merge}:lib/helper2.mjs`), "export const y = 2;", "(git carried the edit to the new name)");
  assert.equal(cli(r.dir, { EVENT: "pull_request", BASE: main, HEAD: head, MERGE: merge }).seccomp, true);
});

test("CLI: a closure passes through a root-level module (the tree's every module is read)", () => {
  const r = repo();
  r.put("scripts/seccomp-policy.mjs", "export const x = 1;\n");
  r.put("scripts/helper.mjs", "export const y = 1;\n");
  r.put("root-glue.mjs", 'import "./scripts/helper.mjs";\n');
  const base = r.commit();
  r.put("scripts/seccomp-policy.mjs", 'import "../root-glue.mjs";\n');
  const main = r.commit();
  r.put("scripts/helper.mjs", "export const y = 2;\n");
  const head = r.commit();
  assert.equal(cli(r.dir, { EVENT: "pull_request", BASE: main, HEAD: head }).seccomp, true);
});

test("the changes job publishes each output from the gate's own key (outputs: <job>: steps.c.outputs.<job>)", () => {
  const yml = fs.readFileSync(join(ROOT, ".github/workflows/test.yml"), "utf8");
  for (const k of JOBS) assert.match(yml, new RegExp(`^      ${k}: \\$\\{\\{ steps\\.c\\.outputs\\.${k} \\}\\}\\r?$`, "m"), k);
});
