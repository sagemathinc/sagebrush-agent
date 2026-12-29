#!/usr/bin/env node
// Which of CI's slow jobs a pull request can affect (.github/workflows/test.yml, the `changes` job). Fail-safe: a
// path runs a job unless it is known not to be one of that job's inputs, and anything unexpected runs every job.
//
//   EVENT=<event name> BASE=<base sha> HEAD=<head sha> node scripts/ci-changes.mjs
//       writes `<job>=true|false` for each of JOBS to $GITHUB_OUTPUT (and stdout)
//
// Every job runs on any event but pull_request, any git failure, a change under .github/ or to ALL_PATHS, and a
// link or submodule anywhere (the launcher job installs the whole tree, whose checker refuses any link). Otherwise,
// per job (fleet-node22 aside: its tests read files across the tree, so only the top-level docs skip it), a changed
// path is NOT an input only when it is:
//   - a top-level doc (*.md, LICENSE-*, .mailmap);
//   - under backup/, launcher/, python/, scripts/ or cloud/ and not one of the job's own files (OWN) or Node closure;
//   - a module under lib/ or bin/, or a top-level test/<name>.mjs, outside the job's Node closure (the static import
//     closure of its ENTRIES; a non-literal import() anywhere in it makes every module under lib/ and bin/ an input);
//   - for fleet-python and cloud only, a non-module file under lib/ or bin/.
// So everything else counts for every job: any data under lib/, bin/ or schema/, anything under test/ but its
// top-level modules (fixtures, test/*.json: the Rust crates embed test/fixtures files), and any path not named here.
// (Renames are a delete plus an add, and names come NUL-separated, never quoted: git diff --no-renames -z.)

import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { posix } from "node:path";
import { fileURLToPath } from "node:url";

/** The gated jobs, by their output names (backup, launcher, seccomp-policy, fleet-node22, fleet-python, cloud). */
export const JOBS = Object.freeze(["backup", "launcher", "seccomp", "fleet", "python", "cloud"]);

/** Paths whose change runs every job: what installs the dependencies, and this gate with its own test. */
export const ALL_PATHS = Object.freeze(["package.json", "package-lock.json", "npm-shrinkwrap.json", "scripts/ci-changes.mjs", "test/ci-changes.test.mjs"]);

/** Each job's own non-Node inputs: its crates and the scripts its steps run (read the workflow and the scripts). */
export const OWN = Object.freeze({
  backup: [/^backup\//, /^scripts\/backup-/, /^scripts\/fetch-test-s3\.sh$/, /^scripts\/pin-(binutils|gcc|debs)\.sh$/, /^scripts\/launcher-build\.sh$/, /^scripts\/apt-install\.sh$/],
  // (it builds both binaries; release-trust-test runs the installer and the checker, and generates the lease manifest;
  //  its scripts name the seccomp policy's. test/ci-changes.test.mjs checks OWN against test.yml's steps, transitively)
  launcher: [/^launcher\//, /^backup\//, /^scripts\/(launcher-build|backup-build|backup-static-check|release-trust-test|release-trust|release-install|pin-binutils|pin-gcc|pin-debs|apt-install)\.sh$/, /^scripts\/seccomp-policy(-ci\.sh|\.mjs)$/],
  seccomp: [/^scripts\/seccomp-policy-ci\.sh$/],
  // (node --test "test/fleet-*.test.mjs" test/tags.test.mjs test/canon.test.mjs: matched by name, so a deleted one counts)
  fleet: [/^test\/fleet-[^/]*\.test\.mjs$/, /^test\/(tags|canon)\.test\.mjs$/],
  python: [/^python\//],
  // (sb-cloud: its crate, the backup sources it builds in (#[path] modules), and the scripts its steps run, cloud-static's too)
  cloud: [/^cloud\//, /^backup\/src\/(config|error|redact|s3)\.rs$/, /^scripts\/(fetch-test-s3|apt-install|backup-static-check)\.sh$/],
});

/**
 * Each job's Node entry points. backup: its third-party check and the s3 rows' driver (backup/tests/s3.rs). launcher:
 * release-trust-test's lease manifest (lease-manifest.mjs, which walks its ROOTS and EXPLICIT modules) and the
 * supervisor it starts (bin/sagebrush-agent.mjs host run). seccomp: the generator seccomp-policy-ci.sh runs.
 */
export const ENTRIES = Object.freeze({
  // (and the storage prefix's contract with the release build: a change to the host modules it imports runs it)
  backup: ["scripts/backup-third-party.mjs", "test/fixtures/host/tree-proof-check.mjs", "test/fleet-host-prefix-contract.test.mjs", "scripts/tmp-guard.mjs"],
  launcher: ["lib/fleet/host/lease-manifest.mjs", "bin/sagebrush-agent.mjs", "lib/fleet/host/host-main.mjs", "lib/fleet/host/lease-main.mjs",
    "lib/fleet/host/restore-resume-main.mjs", "lib/fleet/host/lease-qualified.mjs", "lib/fleet/host/lease-qual-subcases.mjs"],
  seccomp: ["scripts/seccomp-policy.mjs"],
  fleet: (paths) => paths.filter((p) => OWN.fleet.some((r) => r.test(p))),
  python: [],
  cloud: [],
});

/** Import edges a job doesn't follow: the dispatcher's chat and dev-init branches, off the lease path (its DECLARED). */
const SKIP = Object.freeze({
  launcher: ["bin/sagebrush-agent.mjs bin/sagebrush-agent-chat.mjs", "bin/sagebrush-agent.mjs lib/fleet/dev-init.mjs"],
});

const CODE = /\.(mjs|cjs|js)$/;

// ---- the closure ---------------------------------------------------------------------------------------------------

/**
 * A small JavaScript lexer: { specs: [relative or bare specifiers and path-like strings], dynamic: a non-literal
 * import() or require() }. Comments are skipped; strings and template literals are read whole. It throws on anything
 * unterminated (the caller then treats the file as a non-literal import: fail-safe).
 */
export function loadsOf(src) {
  const tk = [];
  const braces = [];
  let i = 0;
  const fail = (what) => { throw new Error(what); };
  const regexOk = () => {
    const p = tk[tk.length - 1];
    if (!p) return true;
    if (p.t === "num" || p.t === "str" || p.t === "tpl" || p.t === "re") return false;
    if (p.t === "id") return ["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"].includes(p.v);
    return !(p.v === ")" || p.v === "]" || p.v === "}");
  };
  // a template's text from i (just past ` or a resuming }) to its end or its next ${: one token per template
  const template = (tok) => {
    for (;;) {
      if (i >= src.length) fail("an unterminated template literal");
      const c = src[i];
      if (c === "\\") { tok.v += src.slice(i, i + 2); tok.esc = true; i += 2; continue; }
      if (c === "`") { i++; return; }
      if (c === "$" && src[i + 1] === "{") { i += 2; tok.subst = true; braces.push(tok); return; }
      tok.v += c; i++;
    }
  };
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (c === "/" && src[i + 1] === "*") { const e = src.indexOf("*/", i + 2); if (e < 0) fail("an unterminated comment"); i = e + 2; continue; }
    if (c === "\"" || c === "'") {
      let v = "", k = i + 1, esc = false;
      for (;; k++) {
        if (k >= src.length || src[k] === "\n") fail("an unterminated string");
        if (src[k] === "\\") {
          // (an escape decoded as JavaScript does, so "seccomp-\u0070olicy.mjs" names its module)
          esc = true;
          const e = src[k + 1];
          let m;
          if (e === "u" && src[k + 2] === "{" && (m = /^\{([0-9a-fA-F]{1,6})\}/.exec(src.slice(k + 2)))) { v += String.fromCodePoint(parseInt(m[1], 16)); k += 1 + m[0].length; continue; }
          if (e === "u" && (m = /^[0-9a-fA-F]{4}/.exec(src.slice(k + 2)))) { v += String.fromCharCode(parseInt(m[0], 16)); k += 5; continue; }
          if (e === "x" && (m = /^[0-9a-fA-F]{2}/.exec(src.slice(k + 2)))) { v += String.fromCharCode(parseInt(m[0], 16)); k += 3; continue; }
          if (e === "\n") { k++; continue; } // (a line continuation)
          v += { n: "\n", t: "\t", r: "\r", b: "\b", f: "\f", v: "\v", 0: "\0" }[e] ?? e;
          k++;
          continue;
        }
        if (src[k] === c) break;
        v += src[k];
      }
      tk.push({ t: "str", v, esc }); i = k + 1; continue;
    }
    if (c === "`") { const tok = { t: "tpl", v: "" }; i++; tk.push(tok); template(tok); continue; }
    if (c === "{") { braces.push(null); tk.push({ t: "p", v: c }); i++; continue; }
    if (c === "}") {
      if (!braces.length) fail("an unbalanced }");
      const open = braces.pop();
      i++;
      if (open) { template(open); continue; } // (the rest of a template; its token is already pushed)
      tk.push({ t: "p", v: c }); continue;
    }
    if (c === "/" && regexOk()) {
      let k = i + 1, cls = false;
      for (;; k++) {
        if (k >= src.length || src[k] === "\n") fail("an unterminated regular expression");
        if (src[k] === "\\") { k++; continue; }
        if (src[k] === "[") cls = true; else if (src[k] === "]") cls = false; else if (src[k] === "/" && !cls) break;
      }
      k++;
      while (k < src.length && /[A-Za-z]/.test(src[k])) k++;
      tk.push({ t: "re" }); i = k; continue;
    }
    if (/[0-9]/.test(c)) { let k = i + 1; while (k < src.length && /[0-9A-Za-z_.]/.test(src[k])) k++; tk.push({ t: "num" }); i = k; continue; }
    if (/[A-Za-z_$\u0080-￿]/.test(c)) { let k = i + 1; while (k < src.length && /[A-Za-z0-9_$\u0080-￿]/.test(src[k])) k++; tk.push({ t: "id", v: src.slice(i, k) }); i = k; continue; }
    tk.push({ t: "p", v: c }); i++;
  }
  if (braces.length) fail("unbalanced braces at the end");
  const lit = (x) => x && ((x.t === "str") || (x.t === "tpl" && !x.subst));
  const is = (x, v) => x && x.t === "p" && x.v === v;
  const specs = [];
  let dynamic = false;
  for (let k = 0; k < tk.length; k++) {
    const x = tk[k];
    if (x.t === "str" || x.t === "tpl") {
      // (any string naming a module by path counts too: a spawned main, a Worker, a path joined to the root)
      if (lit(x) && CODE.test(x.v) && !/\s/.test(x.v)) specs.push(x.v);
      continue;
    }
    if (x.t !== "id" || is(tk[k - 1], ".")) continue;
    if (x.v === "from" && lit(tk[k + 1])) specs.push(tk[k + 1].v);
    else if (x.v === "import" && lit(tk[k + 1])) specs.push(tk[k + 1].v);
    else if ((x.v === "import" || x.v === "require") && is(tk[k + 1], "(")) {
      if (lit(tk[k + 2]) && (is(tk[k + 3], ")") || is(tk[k + 3], ","))) specs.push(tk[k + 2].v);
      else dynamic = true;
    }
  }
  return { specs: [...new Set(specs)], dynamic };
}

/** A specifier from `file`, as a repo path: relative ones from the file, lib/ bin/ test/ scripts/ ones from the root. */
function resolveSpec(file, spec) {
  let p;
  // (Node resolves a relative specifier as a URL: %-escapes name the decoded file; an invalid one names nothing)
  // (and a URL's query or fragment names the same file: "./x.mjs?mode=ci" and "./x.mjs#ci" load ./x.mjs)
  if (spec.startsWith("./") || spec.startsWith("../")) spec = spec.replace(/[?#].*$/s, "");
  if (spec.includes("%")) { try { spec = decodeURIComponent(spec); } catch { return null; } }
  if (spec.startsWith("./") || spec.startsWith("../")) p = posix.normalize(posix.join(posix.dirname(file), spec));
  else if (/^(lib|bin|test|scripts)\//.test(spec)) p = posix.normalize(spec);
  else return null; // (a builtin or a package: package.json runs everything)
  return p.startsWith("../") ? null : p;
}

/**
 * Each job's Node closure from the head tree's modules (`code`: Map of repo path to source): { files: Set of repo
 * paths (missing targets too), libWide: true when a member has a non-literal import or can't be read }.
 */
export function importClosure(code) {
  const out = {};
  for (const job of JOBS) {
    const e = ENTRIES[job];
    const queue = [...(typeof e === "function" ? e([...code.keys()]) : e)];
    const skip = new Set(SKIP[job] ?? []);
    const files = new Set();
    let libWide = false;
    while (queue.length) {
      const f = queue.shift();
      if (files.has(f)) continue;
      files.add(f);
      if (!CODE.test(f) || !code.has(f)) continue;
      let l;
      try { l = loadsOf(code.get(f)); } catch { libWide = true; continue; }
      if (l.dynamic) libWide = true;
      for (const s of l.specs) {
        const p = resolveSpec(f, s);
        if (p && !skip.has(`${f} ${p}`)) queue.push(p);
      }
    }
    out[job] = { files, libWide };
  }
  return out;
}

// ---- the decision --------------------------------------------------------------------------------------------------

const every = (v) => Object.fromEntries(JOBS.map((k) => [k, v]));

/** Whether changed path `p` can affect `job`, given its closure { files, libWide }. */
function input(job, p, { files, libWide }) {
  if (OWN[job].some((r) => r.test(p)) || files.has(p)) return true;
  if (/^[^/]+\.md$/.test(p) || /^LICENSE-[^/]*$/.test(p) || p === ".mailmap") return false;
  // (fleet-node22's tests read files across the tree: backup's shared cases, the launcher's sources for a census, the
  //  build scripts they run. So for it only the top-level docs above are known not to be inputs)
  if (job === "fleet") return true;
  if (/^(backup|launcher|python|scripts|cloud)\//.test(p)) return false;
  if (/^(lib|bin)\//.test(p) && CODE.test(p)) return libWide;
  if (/^test\/[^/]+$/.test(p) && CODE.test(p)) return false;
  if (/^(lib|bin)\//.test(p)) return job !== "python" && job !== "cloud";
  return true;
}

/** The decision for a pull request's changed paths: { backup, launcher, seccomp, fleet, python, cloud }, each a boolean. */
export function affected(paths, { importClosure: closure }) {
  // (a .gitattributes anywhere can change what `git archive` puts in the jobs' trees: export-ignore, filters)
  if (paths.some((p) => p.startsWith(".github/") || ALL_PATHS.includes(p) || /(^|\/)\.gitattributes$/.test(p))) return every(true);
  return Object.fromEntries(JOBS.map((job) => [job, paths.some((p) => input(job, p, closure[job]))]));
}

// ---- git -----------------------------------------------------------------------------------------------------------

const git = (args, opts = {}) => execFileSync("git", args, { maxBuffer: 1 << 30, stdio: ["pipe", "pipe", "pipe"], ...opts });

/** The changed paths from `base` to `head`, each rename a delete and an add: { paths, special: a link or submodule added }. */
export function changedPaths(base, head) {
  const raw = git(["diff", "--no-renames", "--raw", "-z", base, head]).toString("utf8").split("\0");
  const paths = [];
  let special = false;
  // (records: ":<old mode> <new mode> <old sha> <new sha> <status>" then the path)
  for (let k = 0; k + 1 < raw.length; k += 2) {
    const m = /^:\d+ (\d+) /.exec(raw[k]);
    if (!m) throw new Error(`unexpected git diff output: ${raw[k]}`);
    if (m[1] === "120000" || m[1] === "160000") special = true;
    paths.push(raw[k + 1]);
  }
  return { paths, special };
}

/** The tree's modules (every .mjs/.cjs/.js): Map of repo path to source, read from git, not the checkout. */
export function headModules(head) {
  const entries = git(["ls-tree", "-r", "-z", head]).toString("utf8").split("\0").filter(Boolean);
  const want = [];
  for (const e of entries) {
    const [meta, path] = [e.slice(0, e.indexOf("\t")), e.slice(e.indexOf("\t") + 1)];
    const [, type, sha] = meta.split(" ");
    // (every module in the tree, root-level ones too: a closure can pass through any of them)
    if (type === "blob" && CODE.test(path)) want.push([path, sha]);
  }
  const code = new Map();
  if (!want.length) return code;
  const buf = git(["cat-file", "--batch"], { input: want.map(([, sha]) => `${sha}\n`).join("") });
  let at = 0;
  for (const [path, sha] of want) {
    const nl = buf.indexOf(10, at);
    const [got, type, size] = buf.subarray(at, nl).toString().split(" ");
    if (got !== sha || type !== "blob") throw new Error(`git cat-file: unexpected ${got} ${type}`);
    code.set(path, buf.subarray(nl + 1, nl + 1 + Number(size)).toString("utf8"));
    at = nl + 1 + Number(size) + 1;
  }
  return code;
}

/** The whole decision from the workflow's environment: every job unless a pull request's diff says otherwise. */
export function decide({ EVENT, BASE, HEAD, MERGE } = {}) {
  if (EVENT !== "pull_request") return every(true);
  if (!/^[0-9a-f]{40,64}$/.test(BASE ?? "") || !/^[0-9a-f]{40,64}$/.test(HEAD ?? "")) throw new Error("BASE and HEAD must be commit ids");
  const base = git(["merge-base", BASE, HEAD]).toString().trim();
  const merged = /^[0-9a-f]{40,64}$/.test(MERGE ?? "");
  // (the PR's own diff, and with MERGE also the base tip to the merge tree: what the jobs see changed, under main's
  //  names too, e.g. a file main renamed that the PR edits)
  const own = changedPaths(base, HEAD);
  const seen = merged ? changedPaths(BASE, MERGE) : { paths: [], special: false };
  if (own.special || seen.special) return every(true);
  const paths = [...new Set([...own.paths, ...seen.paths])];
  // (the closure from the tree the jobs test: a pull_request run checks out the merge commit, MERGE; base's new
  //  imports of a changed file count. Without MERGE, the head's)
  return affected(paths, { importClosure: importClosure(headModules(merged ? MERGE : HEAD)) });
}

function main() {
  let r;
  try { r = decide(process.env); } catch (e) {
    process.stderr.write(`ci-changes: ${String(e.message).split("\n")[0]}; running every job\n`);
    r = every(true);
  }
  const text = JOBS.map((k) => `${k}=${r[k]}\n`).join("");
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, text);
  process.stdout.write(text);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
