#!/usr/bin/env node
// The scrub gate for the two Rust binaries that print a destination's or a cloud's secrets if anything does: sb-cloud
// (cloud/src) and the backup engine (backup/src). Every line either binary writes to stdout or stderr must go through
// the scrubber (backup/src/redact.rs). This check holds every output site to that rule, against a reviewed inventory
// (cloud/output-sites.json). Its rows are in test/scrub-gate.test.mjs, which runs on every pull request.
//
//   node scripts/scrub-gate.mjs        the violations, one per line; exit 1 if there are any
//
// A seatbelt, not a parser. It reads each .rs file under the roots (recursively), line by line, skipping lines that
// are only a comment, and flags:
//   - a SINK: any mention of stdout or stderr (the functions, the types, a /dev path, the file numbers), a print macro
//     (eprintln, println, eprint, print, dbg) by its bare name, so an alias or a `use` of one counts, or the
//     io::Write trait outside a `use` (a generic writer that a handle can be passed to). A sink line must end
//     `// scrub-gate: <id>`, where <id> is an entry of the inventory for that file. The entry's treatment says what
//     the line may do:
//       helper      one of the two helpers (say_err, say_out): exactly `eprintln!("{}", redact::scrub(x));` or the
//                   println form. There are exactly two, and they are the only lines where a print macro may appear.
//       scrubbed    every write on the line is a scrubbed write (below); a binding (`let w = ...`) or a writer
//                   parameter (`w: &mut impl Write`) on the line makes `w` a tracked writer in that file.
//       bytes       raw bytes by design (cat: the file's own bytes; scrubbing would corrupt them).
//       not-output  not stdout or stderr at all (a hasher, a file); names on it are not tracked.
//   - a WRITE to a tracked writer, anywhere in its file (`write!(w, ..)`, `writeln!(w, ..)`, `w.write_all(..)`,
//     `w.write(..)`, `w.write_fmt(..)`, `Write::write_all(&mut w, ..)`): it must be a scrubbed write.
// A scrubbed write is all on one line and scrubs every argument: a format macro whose placeholders are all `{}` and
// whose arguments are exactly that many, each one `redact::scrub(...)` or `redact::scrub_json(...)` and nothing else;
// or a write_all/write of a byte-string literal (a constant) or of exactly `redact::scrub(...).as_bytes()` (or
// scrub_json's). JSON scrubbed as text (`redact::scrub(&v.to_string())`, anything json in the argument) fails: a number
// in it could become a bare [redacted]; redact::scrub_json scrubs only its strings. A write split across lines, a named
// or inline placeholder (`{x}`, `{:?}`), an extra argument or a partly scrubbed one fails.
// The inventory is checked too: every entry used, its file and treatment valid, a reason given, and its coverage (a
// row of cloud/tests/codex-final.sh, `row:<name>`, or a Rust test, `test:<fn>`) present. A marker on a line with no
// sink is flagged (a stale marker hides nothing, but it misleads the next reader).
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

export const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
export const ROOTS = ["cloud/src", "backup/src"];
export const INVENTORY = "cloud/output-sites.json";
export const TREATMENTS = ["helper", "scrubbed", "bytes", "not-output"];
// (where coverage is looked for: the rows script; Rust tests anywhere in the two crates)
const ROWS = "cloud/tests/codex-final.sh";
const TEST_ROOTS = ["cloud/src", "cloud/tests", "backup/src", "backup/tests"];

const PRINT = /\b(?:eprintln|println|eprint|print|dbg)\b/;
const SINKS = [
  PRINT,
  /\b(?:stdout|stderr|Stdout|Stderr|StdoutLock|StderrLock)\b/,
  /\/dev\/(?:stdout|stderr|tty|fd\/[12])\b/,
  /\b(?:STDOUT_FILENO|STDERR_FILENO)\b/,
  /\blibc::write\b/,
  /\bfrom_raw_fd\s*\(\s*[12]\s*\)/,
];
const WRITE_TRAIT = /\bWrite\b/;
const MARKER = /\/\/\s*scrub-gate:\s*([A-Za-z0-9_-]+)\s*$/;
const ANY_MARKER = /scrub-gate:/;
const HELPER = /^\s*e?println!\("\{\}", redact::scrub\([a-z_]+\)\);\s*$/;

/** Every .rs file under `root` (relative to `base`), recursively, sorted. */
export function rustFiles(base, root) {
  const out = [];
  const walk = (d) => {
    for (const name of readdirSync(join(base, d)).sort()) {
      const p = join(d, name);
      const st = statSync(join(base, p));
      if (st.isDirectory()) walk(p);
      else if (name.endsWith(".rs")) out.push(p.split("\\").join("/"));
    }
  };
  walk(root);
  return out;
}

// The index just past the bracket that closes the one at `open` (parentheses, brackets, braces; strings and chars
// skipped), or -1 if the line ends first.
function closeOf(s, open) {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    const c = s[i];
    if (c === '"') {
      i = endOfString(s, i);
      if (i < 0) return -1;
      continue;
    }
    if (c === "'" && /^'(?:\\.|[^\\'])'/.test(s.slice(i))) {
      i += s.slice(i).match(/^'(?:\\.|[^\\'])'/)[0].length - 1;
      continue;
    }
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c) && --depth === 0) return i + 1;
  }
  return -1;
}

function endOfString(s, at) {
  for (let i = at + 1; i < s.length; i++) {
    if (s[i] === "\\") i++;
    else if (s[i] === '"') return i;
  }
  return -1;
}

// The top-level comma-separated pieces of s (no surrounding brackets), trimmed.
function splitArgs(s) {
  const out = [];
  let depth = 0, start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '"') {
      i = endOfString(s, i);
      if (i < 0) return null;
    } else if ("([{".includes(c)) depth++;
    else if (")]}".includes(c)) depth--;
    else if (c === "," && depth === 0) {
      out.push(s.slice(start, i).trim());
      start = i + 1;
    }
  }
  const last = s.slice(start).trim();
  if (last !== "") out.push(last);
  return out;
}

// Whether `arg` is exactly one `redact::scrub(...)` call, followed by `tail` (e.g. ".as_bytes()") and nothing else.
function isScrubCall(arg, tail = "") {
  const m = arg.match(/^(?:crate::)?redact::scrub(?:_json)?\s*\(/);
  if (!m) return false;
  const end = closeOf(arg, m[0].length - 1);
  return end > 0 && arg.slice(end).replace(/\s+/g, "") === tail;
}

// Whether `arg` scrubs JSON text whole (`redact::scrub(&v.to_string())`, `redact::scrub(&json(..))`): a number in it
// could become a bare [redacted]. JSON goes through redact::scrub_json, which scrubs only its strings.
function scrubsJsonText(arg) {
  const m = arg.match(/^(?:crate::)?redact::scrub\s*\(/);
  return Boolean(m) && /json|\.to_string\(\)/i.test(arg.slice(m[0].length));
}

/** Why the write whose call opens at `code[open]` ("(") isn't a scrubbed write, or null if it is. `kind` is "macro"
 *  (write!/writeln!: the first argument is the target) or the method name. */
export function unscrubbedWhy(code, open, kind) {
  const end = closeOf(code, open);
  if (end < 0) return "a write split across lines";
  const args = splitArgs(code.slice(open + 1, end - 1));
  if (args === null) return "a write split across lines";
  if (kind === "macro") {
    const [, fmt, ...rest] = args;
    if (fmt === undefined) return null; // writeln!(w): a newline
    if (!/^"(?:\\.|[^"\\])*"$/.test(fmt)) return "a format that isn't one plain string literal";
    const holes = fmt.replace(/\{\{|\}\}/g, "").match(/\{[^}]*\}/g) ?? [];
    if (holes.some((h) => h !== "{}")) return "a named or inline placeholder";
    if (rest.length !== holes.length) return "an argument count that isn't the placeholder count";
    if (!rest.every((a) => isScrubCall(a))) return "an argument that isn't exactly redact::scrub(...)";
    if (rest.some(scrubsJsonText)) return "JSON text scrubbed whole (use redact::scrub_json)";
    return null;
  }
  if (kind === "write_fmt") return "write_fmt (use writeln! with scrubbed arguments)";
  if (args.length !== 1) return "a write of more than one argument";
  const [a] = args;
  if (/^b"(?:\\.|[^"\\])*"$/.test(a)) return null; // a constant
  if (isScrubCall(a, ".as_bytes()")) return scrubsJsonText(a) ? "JSON text scrubbed whole (use redact::scrub_json)" : null;
  return "bytes that aren't redact::scrub(...).as_bytes() or a constant";
}

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Each write on `code` as [open-paren index, kind]: to the tracked names, or (all: true) to any target.
function writesOn(code, names, all) {
  const found = [];
  if (!all && names.length === 0) return found;
  const alt = names.map(esc).join("|");
  const target = all ? "" : `\\s*(?:&mut\\s+)?(?:${alt})\\s*,`;
  for (const m of code.matchAll(new RegExp(`\\b(?:write|writeln)\\s*!\\s*\\(${target}`, "g"))) {
    found.push([m.index + m[0].indexOf("("), "macro"]);
  }
  const recv = all ? "" : `\\b(?:${alt})\\s*`;
  for (const m of code.matchAll(new RegExp(`${recv}\\.\\s*(write_all|write|write_fmt|write_vectored)\\s*\\(`, "g"))) {
    found.push([m.index + m[0].length - 1, m[1]]);
  }
  const ufcsTarget = all ? "" : `\\s*&mut\\s+(?:${names.map(esc).join("|")})\\b`;
  for (const m of code.matchAll(new RegExp(`\\bWrite::(write_all|write|write_fmt)\\s*\\(${ufcsTarget}`, "g"))) {
    const open = m.index + m[0].indexOf("(");
    // (the receiver is the first argument: check the rest as a one-argument write)
    const end = closeOf(code, open);
    if (end < 0) {
      found.push([open, m[1]]);
      continue;
    }
    const args = splitArgs(code.slice(open + 1, end - 1)) ?? [];
    found.push([null, m[1], args.slice(1)]);
  }
  return found;
}

function splitMarker(line) {
  const m = line.match(MARKER);
  if (!m) return { code: line, id: null, anyMarker: ANY_MARKER.test(line) };
  return { code: line.slice(0, m.index), id: m[1], anyMarker: true };
}

const USE = /^\s*(?:pub(?:\([^)]*\))?\s+)?use\b/;
const isSink = (code, useLine) => SINKS.some((r) => r.test(code)) || (WRITE_TRAIT.test(code) && !useLine);

/**
 * The violations in `files` ({path: source}) against `inventory` ({sites: [{id, file, treatment, why, coverage}]}):
 * a list of "path:line: why". `exists(ref)` says whether a coverage reference is present (the default: none are, so
 * a caller checking only the source passes `() => true`).
 */
export function violations(files, inventory, exists = () => true) {
  const out = [];
  const sites = new Map();
  for (const s of inventory.sites ?? []) {
    const where = `${INVENTORY}: ${s.id ?? "(no id)"}`;
    if (!s.id || sites.has(s.id)) out.push(`${where}: a missing or repeated id`);
    if (!TREATMENTS.includes(s.treatment)) out.push(`${where}: treatment ${s.treatment} isn't one of ${TREATMENTS.join(", ")}`);
    if (!s.file || !(s.file in files)) out.push(`${where}: file ${s.file} isn't one of the checked files`);
    if (!s.why || s.why.trim().length < 10) out.push(`${where}: no reason given`);
    const cov = s.coverage ?? [];
    if (s.treatment !== "not-output" && cov.length === 0) out.push(`${where}: no coverage named`);
    for (const c of cov) if (!exists(c)) out.push(`${where}: coverage ${c} not found`);
    sites.set(s.id, { ...s, used: 0 });
  }
  if ([...sites.values()].filter((s) => s.treatment === "helper").length !== 2) out.push(`${INVENTORY}: not exactly two helper entries`);
  let helpers = 0;
  for (const [path, src] of Object.entries(files)) {
    const lines = src.split("\n");
    const tracked = [];
    // (two passes: the names first, so a write above its binding's line is checked too)
    for (const line of lines) {
      if (/^\s*\/\//.test(line)) continue;
      const { code, id } = splitMarker(line);
      const site = id && sites.get(id);
      if (!site || site.file !== path || site.treatment !== "scrubbed") continue;
      for (const m of code.matchAll(/\blet\s+(?:mut\s+)?([A-Za-z]\w*)\b/g)) tracked.push(m[1]);
      for (const m of code.matchAll(/\b([A-Za-z_]\w*)\s*:\s*&mut\s+(?:impl|dyn)\s+[\w:]*Write\b/g)) tracked.push(m[1]);
    }
    let inUse = false;
    lines.forEach((line, i) => {
      const at = `${path}:${i + 1}`;
      if (/^\s*\/\//.test(line)) return;
      const { code, id, anyMarker } = splitMarker(line);
      // (a `use` that runs over several lines imports on each of them: the Write trait there isn't a sink)
      const useLine = inUse || USE.test(code);
      inUse = useLine && !/;\s*$/.test(code);
      const sink = isSink(code, useLine);
      let treatment = null;
      if (anyMarker && !id) out.push(`${at}: a scrub-gate marker that isn't \`// scrub-gate: <id>\` at the end of the line`);
      if (id) {
        const site = sites.get(id);
        if (!site) out.push(`${at}: marker ${id} isn't in the inventory`);
        else if (site.file !== path) out.push(`${at}: marker ${id} belongs to ${site.file}`);
        else {
          site.used++;
          treatment = site.treatment;
        }
        if (!sink) out.push(`${at}: a marker on a line with nothing to mark`);
      } else if (sink) {
        out.push(`${at}: writes to stdout or stderr (or can) with no scrub-gate marker`);
      }
      if (PRINT.test(code) && treatment !== "helper") out.push(`${at}: a print macro outside the two helpers`);
      if (treatment === "helper") {
        helpers++;
        if (!HELPER.test(code)) out.push(`${at}: a helper that isn't exactly \`eprintln!("{}", redact::scrub(line));\` (or println!)`);
      }
      const all = treatment === "scrubbed";
      const raw = treatment === "bytes" || treatment === "not-output";
      if (raw) return;
      for (const [open, kind, ufcsRest] of writesOn(code, tracked, all)) {
        let why;
        if (open === null) {
          why = ufcsRest.length !== 1 ? "a write of more than one argument"
            : /^b"(?:\\.|[^"\\])*"$/.test(ufcsRest[0]) ? null
            : isScrubCall(ufcsRest[0], ".as_bytes()") ? (scrubsJsonText(ufcsRest[0]) ? "JSON text scrubbed whole (use redact::scrub_json)" : null)
            : "bytes that aren't redact::scrub(...).as_bytes() or a constant";
        } else why = unscrubbedWhy(code, open, kind);
        if (why) out.push(`${at}: an unscrubbed write: ${why}`);
      }
    });
  }
  if (helpers !== 2) out.push(`${helpers} lines marked as a helper, not exactly two`);
  for (const s of sites.values()) if (s.used === 0 && s.file in files) out.push(`${INVENTORY}: ${s.id} marks no line in ${s.file}`);
  return out;
}

/** Whether a coverage reference names something present in the repository at `base`. */
export function coverageExists(base) {
  const rows = readFileSync(join(base, ROWS), "utf8");
  const tests = TEST_ROOTS.filter((r) => existsSync(join(base, r))).flatMap((r) => rustFiles(base, r)).map((p) => readFileSync(join(base, p), "utf8")).join("\n");
  return (ref) => {
    const [kind, name] = ref.split(":");
    if (!/^[A-Za-z0-9_]+$/.test(name ?? "")) return false;
    if (kind === "row") return new RegExp(`^item${name}\\(\\)`, "m").test(rows);
    // (a #[test] among the attribute lines right above the function)
    if (kind === "test") return new RegExp(`#\\[test\\]\\s*\\n(?:\\s*#\\[[^\\n]*\\n)*\\s*(?:pub\\s+)?fn ${name}\\(`).test(tests);
    return false;
  };
}

/** The tree's own files and inventory, checked. */
export function checkTree(base = REPO) {
  const files = {};
  for (const root of ROOTS) for (const p of rustFiles(base, root)) files[p] = readFileSync(join(base, p), "utf8");
  const inventory = JSON.parse(readFileSync(join(base, INVENTORY), "utf8"));
  return { files, violations: violations(files, inventory, coverageExists(base)) };
}

if (process.argv[1] && relative(process.argv[1], fileURLToPath(import.meta.url)) === "") {
  const { violations: v } = checkTree();
  for (const line of v) console.log(line);
  process.exit(v.length ? 1 : 0);
}
