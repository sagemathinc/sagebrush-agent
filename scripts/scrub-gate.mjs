#!/usr/bin/env node
// The scrub gate for the two Rust binaries that hold a destination's or a cloud's secrets: sb-cloud (cloud/src) and
// the backup engine (backup/src). Every line either binary writes to stdout or stderr must go through the scrubber
// (backup/src/redact.rs). This check holds every output site to that rule, against a reviewed inventory
// (cloud/output-sites.json). Its rows are in test/scrub-gate.test.mjs, which runs on every pull request.
//
//   node scripts/scrub-gate.mjs        the violations, one per line; exit 1 if there are any
//
// A seatbelt, not a parser: it fails closed on the forms below, and what it can't follow among them is a violation.
// Output built by obfuscation (a path assembled with concat! or format!, a macro that generates a print, code that
// hides a handle behind other names) is out of its reach and left to review; so is a dependency's own output. It reads each .rs file under the
// roots (recursively) with its comments blanked out (strings are kept, so a sink named in a string still counts), and
// works on whole statements, whatever the line breaks. It flags:
//   - a SINK not inside a marked statement: any mention of stdout or stderr (the functions, the types, a /dev or
//     /proc/self/fd path, the file numbers, `1 as RawFd`), a print macro (eprintln, println, eprint, print, dbg) by
//     its bare name (so an alias or a `use` of one counts), a raw descriptor (from_raw_fd, borrow_raw), a libc, nix
//     or rustix write, or the io::Write trait outside a `use` (a generic writer a handle can be passed to). A marked
//     statement begins on a line that ends `// scrub-gate: <id>`, where <id> is an entry of the inventory for that
//     file; EXACTLY one statement per id. The entry's treatment says what the statement may be:
//       helper      one of the two helpers (say_err, say_out): exactly `let _ = writeln!(std::io::stderr(), "{}",
//                   redact::scrub(x));` or `let said = writeln!(std::io::stdout(), ...);` (not a print macro, which ends
//                   the program when the line can't be written). There are exactly two; no statement may have a print macro.
//       scrubbed    one of three forms the gate can follow, and nothing else:
//                   - a binding of a handle: `let [mut] w = <h>;`, where <h> is stdout() or stderr(), maybe locked,
//                     maybe in a BufWriter or LineWriter; `w` becomes a TRACKED writer in that file;
//                   - a function signature whose every io::Write is the type of a simple parameter (`w: &mut impl
//                     Write`, `mut w: impl Write`, `w: &mut dyn Write`, `w: &mut W` or `w: W` with `W: Write`), each
//                     such parameter TRACKED in that file;
//                   - one scrubbed write (below) to a handle or a tracked writer, alone (`let _ =` and `?` allowed).
//                   A field, a tuple or destructured binding, a closure, a handle passed to a function, io::copy, or
//                   anything else: "a scrubbed site the gate can't follow".
//       bytes       raw bytes by design (cat: the file's own bytes); the statement must be exactly the inventory's
//                   `code` for it, so a changed raw site fails until the inventory is reviewed again.
//       not-output  not stdout or stderr (a file, a hasher, a descriptor this code just opened); bound to its `code`
//                   the same way, and with no stdout, stderr or print macro in it.
//   - a child process (Command::, Stdio::: it inherits stdout and stderr), and a scrubber defined anywhere but
//     backup/src/redact.rs (an inline `mod redact { .. }`, a `fn scrub..`, or another module imported as `redact`);
//     sb-cloud's `mod redact;` must carry exactly `#[path = "../../backup/src/redact.rs"]`, the backup binary's none,
//     and no other file may declare one.
//   - a scrubbed write's own arguments that name a sink (a block, closure or match arm inside the scrub call that
//     writes elsewhere).
//   - a TRACKED writer used anywhere in its file but in a scrubbed write, `.flush()`, its own declaration, or passed
//     as `&mut w` to a function of the same file whose signature is a marked scrubbed one.
// A scrubbed write scrubs every argument: a format macro (write!, writeln!) whose placeholders are all `{}` and whose
// arguments are exactly that many, each exactly `redact::scrub(..)`, `redact::scrub_json(..)` or
// `redact::scrub_or(.., <constant>)`; or a write_all/write of a byte-string literal (a constant) or of exactly
// `redact::scrub(..).as_bytes()` (or scrub_json's). JSON scrubbed as text (`redact::scrub(&v.to_string())`, anything
// json in the argument) fails: a number in it could become a bare [redacted]; redact::scrub_json scrubs only strings.
// The inventory is checked too: every entry used exactly once, its file and treatment valid, a reason given, its
// coverage (a row of cloud/tests/codex-final.sh, `row:<name>`, or a Rust test, `test:<fn>`) present, and the `code`
// of a bytes or not-output entry. A marker on a statement with no sink, or not on the line its statement begins, fails.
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
const STD = /\b(?:stdout|stderr|Stdout|Stderr|StdoutLock|StderrLock)\b|\/dev\/(?:stdout|stderr|tty|fd\/[12])\b|\/proc\/self\/fd\/[12]\b|\b(?:STDOUT_FILENO|STDERR_FILENO)\b|\b[12]\s*as\s+(?:[\w:]*::)?RawFd\b/;
const RAW = /\b(?:Command|Stdio)\s*::|\bfrom_raw_fd\b|\bborrow_raw\b|\blibc::(?:write|writev|dprintf|printf|puts|fputs|fwrite)\b|\b(?:nix|rustix)::[\w:]*\b(?:write\w*|stdout|stderr)\b/;
const WRITE_TRAIT = /\bWrite\b/;
// sb-cloud's one way to the scrubber: the backup crate's file, by this exact attribute
const REDACT_PATH = '#[path = "../../backup/src/redact.rs"]';
const MARKER = /^\/\/\s*scrub-gate:\s*([A-Za-z0-9_-]+)\s*$/;
const HELPER = /^let (?:_ = writeln!\(std::io::stderr|said = writeln!\(std::io::stdout)\(\), "\{\}", redact::scrub\([a-z_]+\)\);$/;
// a handle: stdout() or stderr(), any path to it, maybe locked
const HANDLE = String.raw`(?:(?:std::)?(?:io::)?(?:stdout|stderr)\(\s*\)(?:\s*\.\s*lock\(\s*\))?)`;
const HANDLE_RE = new RegExp(`^${HANDLE}$`);
const BINDING_EXPR = new RegExp(String.raw`^(?:${HANDLE}|(?:std::)?(?:io::)?(?:BufWriter|LineWriter)::new\(\s*${HANDLE}\s*\))$`);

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

// The end (index just past) of the string literal starting at s[at] (a quote, or the r/b/br of a raw or byte string),
// or -1 if it doesn't close.
function stringEnd(s, at) {
  let i = at;
  if (s[i] === "b") i++;
  if (s[i] === "r") {
    let j = i + 1, hashes = 0;
    while (s[j] === "#") hashes++, j++;
    if (s[j] !== '"') return -1;
    const close = '"' + "#".repeat(hashes);
    const k = s.indexOf(close, j + 1);
    return k < 0 ? -1 : k + close.length;
  }
  for (let k = i + 1; k < s.length; k++) {
    if (s[k] === "\\") k++;
    else if (s[k] === '"') return k + 1;
  }
  return -1;
}

const CHAR_LIT = /^b?'(?:\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'/;
const isIdent = (c) => c !== undefined && /[A-Za-z0-9_]/.test(c);

/** `src` with every comment replaced by spaces (newlines kept, so offsets and lines stay), and each line's comment
 *  texts (to find the markers in). Strings and chars are kept as they are. */
export function lex(src) {
  const out = src.split("");
  const comments = new Map(); // line index -> [comment texts]
  let line = 0;
  const note = (l, t) => comments.set(l, [...(comments.get(l) ?? []), t]);
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\n") {
      line++;
      continue;
    }
    if (c === "/" && src[i + 1] === "/") {
      let j = src.indexOf("\n", i);
      if (j < 0) j = src.length;
      note(line, src.slice(i, j));
      for (let k = i; k < j; k++) out[k] = " ";
      i = j - 1;
      continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      let depth = 0, j = i;
      for (; j < src.length; j++) {
        if (src[j] === "/" && src[j + 1] === "*") depth++, j++;
        else if (src[j] === "*" && src[j + 1] === "/") {
          j++;
          if (--depth === 0) break;
        }
      }
      for (let k = i; k <= j && k < src.length; k++) {
        if (src[k] === "\n") line++;
        else out[k] = " ";
      }
      i = j;
      continue;
    }
    const prevIdent = isIdent(src[i - 1]);
    if (c === '"' || (!prevIdent && (/^r#*"/.test(src.slice(i, i + 4)) || /^br#*"/.test(src.slice(i, i + 5)) || src.startsWith('b"', i)))) {
      const end = stringEnd(src, i);
      if (end < 0) return { code: out.join(""), comments, error: "an unterminated string" };
      for (let k = i; k < end; k++) if (src[k] === "\n") line++;
      i = end - 1;
      continue;
    }
    if (c === "'" || (c === "b" && !prevIdent && src[i + 1] === "'")) {
      const m = src.slice(i, i + 16).match(CHAR_LIT);
      if (m) i += m[0].length - 1;
      continue;
    }
  }
  return { code: out.join(""), comments };
}

// The index just past the bracket that closes the one at s[open] (strings and chars skipped), or -1.
function closeOf(s, open) {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    const c = s[i];
    if (c === '"' || ((c === "r" || c === "b") && !isIdent(s[i - 1]) && /^(?:b?r#*"|b")/.test(s.slice(i, i + 5)))) {
      const end = stringEnd(s, i);
      if (end < 0) return -1;
      i = end - 1;
      continue;
    }
    if (c === "'" || (c === "b" && s[i + 1] === "'")) {
      const m = s.slice(i, i + 16).match(CHAR_LIT);
      if (m) i += m[0].length - 1;
      continue;
    }
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c) && --depth === 0) return i + 1;
  }
  return -1;
}

// The end of the statement starting at s[from]: just past the first `;` or `{` at its own depth (in a `let`, a block
// is part of the value, and in a `use` a group, so only the `;`), or at a `}` that closes an enclosing block, or the
// end of s.
function statementEnd(s, from) {
  const isLet = /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:let|use)\b/.test(s.slice(from, from + 24));
  for (let i = from; i < s.length; i++) {
    const c = s[i];
    if (c === '"' || ((c === "r" || c === "b") && !isIdent(s[i - 1]) && /^(?:b?r#*"|b")/.test(s.slice(i, i + 5)))) {
      const end = stringEnd(s, i);
      if (end < 0) return s.length;
      i = end - 1;
    } else if (c === "'" || (c === "b" && s[i + 1] === "'")) {
      const m = s.slice(i, i + 16).match(CHAR_LIT);
      if (m) i += m[0].length - 1;
    } else if (c === "(" || c === "[" || (c === "{" && isLet)) {
      const end = closeOf(s, i);
      if (end < 0) return s.length;
      i = end - 1;
    } else if (c === ";" || c === "{") return i + 1;
    else if (c === "}") return i;
  }
  return s.length;
}

// The top-level comma-separated pieces of s (no surrounding brackets), trimmed and with their whitespace collapsed.
function splitArgs(s) {
  const out = [];
  let depth = 0, start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '"' || ((c === "r" || c === "b") && !isIdent(s[i - 1]) && /^(?:b?r#*"|b")/.test(s.slice(i, i + 5)))) {
      const end = stringEnd(s, i);
      if (end < 0) return null;
      i = end - 1;
    } else if ("([{<".includes(c) && !(c === "<" && s[i - 1] === " " && s[i + 1] === " ")) depth++;
    else if (")]}>".includes(c) && !(c === ">" && (s[i - 1] === "-" || s[i - 1] === "=" || (s[i - 1] === " " && s[i + 1] === " ")))) depth--;
    else if (c === "," && depth === 0) {
      out.push(s.slice(start, i));
      start = i + 1;
    }
  }
  out.push(s.slice(start));
  return out.map((a) => a.replace(/\s+/g, " ").trim()).filter((a, k, all) => a !== "" || k < all.length - 1);
}

const norm = (s) => s.replace(/\s+/g, " ").trim();

// Whether `arg` is exactly one scrubbing call, followed by `tail` (e.g. ".as_bytes()") and nothing else.
function isScrubCall(arg, tail = "") {
  const m = arg.match(/^(?:crate::)?redact::(scrub|scrub_json|scrub_or)\s*\(/);
  if (!m) return false;
  const end = closeOf(arg, m[0].length - 1);
  if (end < 0 || arg.slice(end).replace(/\s+/g, "") !== tail) return false;
  if (m[1] === "scrub_or") {
    // (the fallback is a constant: a plain string literal or a CONSTANT's name)
    const a = splitArgs(arg.slice(m[0].length, end - 1));
    return a !== null && a.length === 2 && /^(?:"[^"\\{}]*"|[A-Z][A-Z0-9_]*)$/.test(a[1]);
  }
  return true;
}

// Whether `arg` scrubs JSON text whole (`redact::scrub(&v.to_string())`, `redact::scrub(&json(..))`).
function scrubsJsonText(arg) {
  const m = arg.match(/^(?:crate::)?redact::scrub(?:_or)?\s*\(/);
  return Boolean(m) && /json|\.to_string\(\)/i.test(arg.slice(m[0].length));
}

const JSON_TEXT = "JSON text scrubbed whole (use redact::scrub_json)";

/** Why the write whose call opens at code[open] isn't a scrubbed write, or null if it is. `kind` is "macro"
 *  (write!/writeln!: the first argument is the target) or the method name; `skip` arguments are dropped first (the
 *  receiver of a `Write::write_all(&mut w, ..)`). */
export function unscrubbedWhy(code, open, kind, skip = 0) {
  const end = closeOf(code, open);
  if (end < 0) return "a write the gate can't read to its end";
  let args = splitArgs(code.slice(open + 1, end - 1));
  if (args === null) return "a write the gate can't read to its end";
  args = args.slice(skip);
  if (kind === "macro") {
    const [, fmt, ...rest] = args;
    if (fmt === undefined) return null; // writeln!(w): a newline
    if (!/^"(?:\\.|[^"\\])*"$/.test(fmt)) return "a format that isn't one plain string literal";
    const holes = fmt.replace(/\{\{|\}\}/g, "").match(/\{[^}]*\}/g) ?? [];
    if (holes.some((h) => h !== "{}")) return "a named or inline placeholder";
    if (rest.length !== holes.length) return "an argument count that isn't the placeholder count";
    if (!rest.every((a) => isScrubCall(a))) return "an argument that isn't exactly a redact:: scrub call";
    if (rest.some(scrubsJsonText)) return JSON_TEXT;
    return null;
  }
  if (kind === "write_fmt" || kind === "write_vectored" || kind === "write_str") return `${kind} (use writeln! with scrubbed arguments)`;
  if (args.length !== 1) return "a write of more than one argument";
  const [a] = args;
  if (/^b"(?:\\.|[^"\\])*"$/.test(a)) return null; // a constant
  if (isScrubCall(a, ".as_bytes()")) return scrubsJsonText(a) ? JSON_TEXT : null;
  return "bytes that aren't redact::scrub(..).as_bytes() or a constant";
}

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Every write to one of `names` in `code`: {at (where the write expression starts), open (its call's paren), kind,
// skip, end}.
function writesTo(code, names) {
  if (names.length === 0) return [];
  const alt = names.map(esc).join("|");
  const found = [];
  for (const m of code.matchAll(new RegExp(String.raw`\b(?:write|writeln)\s*!\s*\(\s*(?:&\s*mut\s+)?(?:${alt})\b\s*[,)]`, "g"))) {
    found.push({ at: m.index, open: m.index + m[0].indexOf("("), kind: "macro", skip: 0 });
  }
  for (const m of code.matchAll(new RegExp(String.raw`\b(?:${alt})\s*\.\s*(write_all|write|write_fmt|write_vectored|write_str)\s*\(`, "g"))) {
    found.push({ at: m.index, open: m.index + m[0].length - 1, kind: m[1], skip: 0 });
  }
  for (const m of code.matchAll(new RegExp(String.raw`\b(?:(?:std::)?(?:io::)?Write::)(write_all|write|write_fmt)\s*\(\s*&\s*mut\s+(?:${alt})\b`, "g"))) {
    found.push({ at: m.index, open: m.index + m[0].indexOf("("), kind: m[1], skip: 1 });
  }
  for (const f of found) f.end = closeOf(code, f.open);
  return found;
}

const USE = /^\s*(?:pub(?:\([^)]*\))?\s+)?use\b/;

/** A marked scrubbed statement, read: {kind: "binding"|"signature"|"write", names, fn, why} (why: a reason it can't
 *  be followed, or a write's own failure). */
function scrubbedForm(stmt) {
  const s = norm(stmt);
  // (a) a binding of a handle
  const b = s.match(/^let\s+(?:mut\s+)?([A-Za-z]\w*)\s*(?::[^=]+)?=\s*(.*?)\s*;$/);
  if (b && BINDING_EXPR.test(b[2])) return { kind: "binding", names: [b[1]] };
  // (b) a function signature
  const f = s.match(/^(?:pub(?:\([^)]*\))?\s+)?(?:const\s+|async\s+|unsafe\s+)*fn\s+([A-Za-z_]\w*)\s*/);
  if (f) {
    let rest = s.slice(f[0].length);
    let generics = "";
    if (rest.startsWith("<")) {
      let depth = 0, k = 0;
      for (; k < rest.length; k++) {
        if (rest[k] === "<") depth++;
        else if (rest[k] === ">" && rest[k - 1] !== "-" && --depth === 0) break;
      }
      generics = rest.slice(1, k);
      rest = rest.slice(k + 1).trimStart();
    }
    if (!rest.startsWith("(")) return { why: "a scrubbed site the gate can't follow" };
    const pend = closeOf(rest, 0);
    if (pend < 0) return { why: "a scrubbed site the gate can't follow" };
    const params = splitArgs(rest.slice(1, pend - 1)) ?? [];
    const tail = rest.slice(pend); // the return type and where clause
    const where = (tail.match(/\bwhere\b(.*)$/) ?? ["", ""])[1];
    const bounds = new Map(); // generic name -> whether its bound is io::Write
    for (const g of [...splitArgs(generics) ?? [], ...(splitArgs(where.replace(/[{;]\s*$/, "")) ?? [])]) {
      const m = g.match(/^([A-Z]\w*)\s*:\s*(.*)$/);
      if (m) bounds.set(m[1], (bounds.get(m[1]) ?? false) || /^(?:(?:std::)?(?:io::)?Write)(?:\s*\+\s*[\w:']+)*$/.test(m[2].trim()));
    }
    const names = [], usedGenerics = new Set();
    let accounted = 0;
    for (const p of params) {
      const m = p.match(/^(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*(.*)$/);
      if (!m) continue;
      const ty = m[2].trim();
      if (/^(?:&\s*mut\s+)?(?:impl|dyn)\s+(?:std::)?(?:io::)?Write$/.test(ty)) {
        names.push(m[1]);
        accounted++;
      } else {
        const g = ty.match(/^(?:&\s*mut\s+)?([A-Z]\w*)$/);
        if (g && bounds.get(g[1])) {
          names.push(m[1]);
          usedGenerics.add(g[1]);
        }
      }
    }
    const writes = (s.match(/\bWrite\b/g) ?? []).length;
    if (names.length === 0 || writes !== accounted + usedGenerics.size || STD.test(s) || PRINT.test(s) || RAW.test(s)) {
      return { why: "a scrubbed site the gate can't follow (a writer that isn't a simple parameter)" };
    }
    return { kind: "signature", names, fn: f[1] };
  }
  return { kind: "write" };
}

/**
 * The violations in `files` ({path: source}) against `inventory` ({sites: [{id, file, treatment, why, coverage,
 * code?}]}): a list of "path:line: why". `exists(ref)` says whether a coverage reference is present.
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
    if ((s.treatment === "bytes" || s.treatment === "not-output") && !s.code) out.push(`${where}: a ${s.treatment} entry without the code it allows`);
    const cov = s.coverage ?? [];
    if (s.treatment !== "not-output" && cov.length === 0) out.push(`${where}: no coverage named`);
    for (const c of cov) if (!exists(c)) out.push(`${where}: coverage ${c} not found`);
    sites.set(s.id, { ...s, used: 0 });
  }
  if ([...sites.values()].filter((s) => s.treatment === "helper").length !== 2) out.push(`${INVENTORY}: not exactly two helper entries`);
  let helpers = 0;
  for (const [path, src] of Object.entries(files)) {
    const { code, comments, error } = lex(src);
    if (error) {
      out.push(`${path}: ${error}: the gate can't read the file`);
      continue;
    }
    const starts = [0];
    for (let i = 0; i < code.length; i++) if (code[i] === "\n") starts.push(i + 1);
    const lineOf = (off) => {
      let lo = 0, hi = starts.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (starts[mid] <= off) lo = mid;
        else hi = mid - 1;
      }
      return lo;
    };
    const lineText = (l) => code.slice(starts[l], l + 1 < starts.length ? starts[l + 1] - 1 : code.length);
    // (the statements: each `use`, for the trait's exemption; each marked one, by its first line)
    const useLines = new Set();
    const marked = []; // {line, id, site, stmtFrom, stmtTo}
    for (let l = 0; l < starts.length; l++) {
      const t = lineText(l);
      if (USE.test(t)) {
        const end = statementEnd(code, starts[l]);
        for (let k = l; k <= lineOf(Math.max(end - 1, starts[l])); k++) useLines.add(k);
      }
      for (const c of comments.get(l) ?? []) {
        if (!/scrub-gate:/.test(c)) continue;
        const m = c.match(MARKER);
        const at = `${path}:${l + 1}`;
        if (!m) {
          out.push(`${at}: a scrub-gate marker that isn't \`// scrub-gate: <id>\` at the end of the line`);
          continue;
        }
        const id = m[1];
        const site = sites.get(id);
        if (!site) out.push(`${at}: marker ${id} isn't in the inventory`);
        else if (site.file !== path) out.push(`${at}: marker ${id} belongs to ${site.file}`);
        const first = t.search(/\S/);
        if (first < 0) {
          out.push(`${at}: a marker on a line with no code`);
          continue;
        }
        // (the marked line must begin its statement: the code before it ends one, or opens or closes a block)
        const before = code.slice(0, starts[l] + first).replace(/\s+$/, "");
        if (before !== "" && !/[;{}]$/.test(before) && !/#\[[^\]]*\]$/.test(before)) out.push(`${at}: a marker not on the line its statement begins`);
        const from = starts[l] + first;
        const to = statementEnd(code, from);
        if (site && site.file === path) {
          site.used++;
          marked.push({ line: l, id, site, from, to });
        }
      }
    }
    // (the tracked writers: names bound or taken as parameters by marked scrubbed statements)
    const tracked = new Map(); // name -> declaration line
    const passFns = new Set();
    const forms = new Map(); // marked index -> form
    marked.forEach((mk, k) => {
      if (mk.site.treatment !== "scrubbed") return;
      const form = scrubbedForm(code.slice(mk.from, mk.to));
      forms.set(k, form);
      for (const n of form.names ?? []) tracked.set(n, mk.line);
      if (form.kind === "signature") passFns.add(form.fn);
    });
    const names = [...tracked.keys()];
    // (every write to a tracked writer, anywhere in the file, is held to the rule)
    const writes = writesTo(code, names);
    const writeSpans = [];
    for (const w of writes) {
      const at = `${path}:${lineOf(w.at) + 1}`;
      const why = w.end < 0 ? "a write the gate can't read to its end" : unscrubbedWhy(code, w.open, w.kind, w.skip);
      if (why) out.push(`${at}: an unscrubbed write: ${why}`);
      writeSpans.push([w.at, w.end < 0 ? code.length : w.end]);
    }
    // (every other use of a tracked writer: its declaration, .flush(), or passed to a marked function of this file)
    if (names.length) {
      const alt = names.map(esc).join("|");
      const ok = [];
      for (const m of code.matchAll(new RegExp(String.raw`\b(?:${alt})\s*\.\s*flush\s*\(\s*\)`, "g"))) ok.push([m.index, m.index + m[0].length]);
      if (passFns.size) {
        const fns = [...passFns].map(esc).join("|");
        for (const m of code.matchAll(new RegExp(String.raw`(?:\bself\s*\.\s*|\bSelf\s*::\s*|\b)(?:${fns})\s*\(\s*&\s*mut\s+(?:${alt})\b`, "g"))) ok.push([m.index, m.index + m[0].length]);
      }
      for (const m of code.matchAll(new RegExp(String.raw`\b(?:${alt})\b`, "g"))) {
        const l = lineOf(m.index);
        const inSpan = [...writeSpans, ...ok].some(([a, b]) => m.index >= a && m.index < b);
        const decl = marked.some((mk) => mk.site.treatment === "scrubbed" && m.index >= mk.from && m.index < mk.to && (forms.get(marked.indexOf(mk))?.names ?? []).includes(m[0]));
        if (!inSpan && !decl) out.push(`${path}:${l + 1}: the tracked writer ${m[0]} used where the gate can't follow it`);
      }
    }
    // (each marked statement, by its treatment)
    marked.forEach((mk, k) => {
      const at = `${path}:${mk.line + 1}`;
      const stmt = code.slice(mk.from, mk.to);
      const s = norm(stmt);
      const sink = STD.test(stmt) || PRINT.test(stmt) || RAW.test(stmt) || WRITE_TRAIT.test(stmt) || writes.some((w) => w.at >= mk.from && w.at < mk.to);
      if (!sink) out.push(`${at}: a marker on a statement with nothing to mark`);
      const t = mk.site.treatment;
      if (PRINT.test(stmt)) out.push(`${at}: a print macro`);
      if (t === "helper") {
        helpers++;
        if (!HELPER.test(s)) out.push(`${at}: a helper that isn't exactly \`let _ = writeln!(std::io::stderr(), "{}", redact::scrub(line));\` (or \`let said =\` and stdout)`);
      } else if (t === "bytes" || t === "not-output") {
        if (mk.site.code && s !== norm(mk.site.code)) out.push(`${at}: ${mk.id} isn't the code the inventory allows (${norm(mk.site.code)})`);
        if (t === "not-output" && (STD.test(stmt) || PRINT.test(stmt))) out.push(`${at}: a not-output site that names stdout, stderr or a print macro`);
      } else if (t === "scrubbed") {
        const form = forms.get(k);
        if (form.why) out.push(`${at}: ${form.why}`);
        else if (form.kind === "write") {
          // (one scrubbed write to a handle or a tracked writer, alone)
          const re = new RegExp(String.raw`^(?:let\s+_\s*=\s*)?(?:(write|writeln)\s*!\s*\(\s*(${HANDLE}|(?:&\s*mut\s+)?(?:${names.map(esc).join("|") || "\\b\\B"}))\s*[,)]|(${HANDLE})\s*\.\s*(write_all|write|write_fmt|write_vectored)\s*\()`);
          const m = stmt.trimStart().match(re);
          if (!m) {
            out.push(`${at}: a scrubbed site the gate can't follow`);
            return;
          }
          // (its arguments, after the target or receiver, name no other sink: a block, closure or match arm inside the
          //  scrub call could write anywhere)
          const after = stmt.trimStart().slice(m[0].length);
          if (STD.test(after) || RAW.test(after) || WRITE_TRAIT.test(after) || PRINT.test(after)) out.push(`${at}: a scrubbed write whose arguments reach another sink`);
          const lead = mk.from + (stmt.length - stmt.trimStart().length);
          const open = lead + (m[1] ? m[0].indexOf("(") : m[0].length - 1);
          const kind = m[1] ? "macro" : m[4];
          const end = closeOf(code, open);
          const why = end < 0 ? "a write the gate can't read to its end" : unscrubbedWhy(code, open, kind);
          if (why && !writes.some((w) => w.open === open)) out.push(`${at}: an unscrubbed write: ${why}`);
          // (nothing else in the statement: at most `?` and the `;`)
          if (end > 0 && !/^\s*\??\s*;?\s*$/.test(code.slice(end, mk.to))) out.push(`${at}: a scrubbed site the gate can't follow (more than one write)`);
        }
      }
    });
    // (the scrubber is backup/src/redact.rs and nothing else: sb-cloud declares it with exactly REDACT_PATH, the
    //  backup binary as its own plain module, and no other file declares a redact module)
    for (const m of code.matchAll(/((?:#\[[^\]]*\]\s*)*)\bmod\s+redact\s*;/g)) {
      const attrs = m[1].match(/#\[[^\]]*\]/g) ?? [];
      const paths = attrs.filter((a) => /^#\[\s*path\b/.test(a));
      const at = `${path}:${lineOf(m.index + m[1].length) + 1}`;
      if (path === "cloud/src/main.rs") {
        if (paths.length !== 1 || paths[0].replace(/\s+/g, " ") !== REDACT_PATH) out.push(`${at}: sb-cloud's redact module isn't exactly ${REDACT_PATH}`);
      } else if (path === "backup/src/main.rs") {
        if (paths.length) out.push(`${at}: the backup binary's redact module must be its own backup/src/redact.rs (no #[path])`);
      } else out.push(`${at}: a redact module declared outside the two binaries' main.rs`);
    }
    // (no inline redact module, no other fn scrub.., no other module imported under its name)
    if (path !== "backup/src/redact.rs") {
      for (const m of code.matchAll(/\bmod\s+redact\s*\{|\bfn\s+scrub\w*\s*[<(]|\bas\s+redact\b/g)) out.push(`${path}:${lineOf(m.index) + 1}: a scrubber defined outside backup/src/redact.rs`);
    }
    // (every sink outside a marked statement: the marked statements' own text blanked, so whatever else shares a line
    //  with one is still read)
    const outside = code.split("");
    for (const mk of marked) for (let k = mk.from; k < mk.to; k++) if (outside[k] !== "\n") outside[k] = " ";
    const rest = outside.join("");
    for (let l = 0; l < starts.length; l++) {
      const t = rest.slice(starts[l], l + 1 < starts.length ? starts[l + 1] - 1 : rest.length);
      const sink = STD.test(t) || PRINT.test(t) || RAW.test(t) || (WRITE_TRAIT.test(t) && !useLines.has(l));
      if (sink) out.push(`${path}:${l + 1}: writes to stdout or stderr (or can) with no scrub-gate marker`);
      if (PRINT.test(t)) out.push(`${path}:${l + 1}: a print macro`);
    }
  }
  if (helpers !== 2) out.push(`${helpers} statements marked as a helper, not exactly two`);
  for (const s of sites.values()) {
    if (!(s.file in files)) continue;
    if (s.used === 0) out.push(`${INVENTORY}: ${s.id} marks no statement in ${s.file}`);
    if (s.used > 1) out.push(`${INVENTORY}: ${s.id} marks ${s.used} statements in ${s.file}, not exactly one`);
  }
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
