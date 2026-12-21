// The scrub gate (scripts/scrub-gate.mjs): the tree passes it against its inventory (cloud/output-sites.json), and
// each way a line could reach stdout or stderr unscrubbed is caught, one row per form.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { checkTree, rustFiles, violations } from "../scripts/scrub-gate.mjs";

const F = "cloud/src/a.rs";
// (the two helpers every inventory needs, as the tree has them)
const HELPERS = `pub(crate) fn say_err(line: &str) {
    eprintln!("{}", redact::scrub(line)); // scrub-gate: say-err
}
pub(crate) fn say_out(line: &str) {
    println!("{}", redact::scrub(line)); // scrub-gate: say-out
}
`;
const site = (id, treatment, extra = {}) => ({ id, file: F, treatment, why: "a reviewed reason for this site", coverage: ["row:x"], ...extra });
const BASE = [site("say-err", "helper"), site("say-out", "helper")];
const check = (src, sites = [], exists = () => true) => violations({ [F]: HELPERS + src }, { sites: [...BASE, ...sites] }, exists);
const flags = (src, sites, what) => {
  const v = check(src, sites);
  assert.ok(v.some((x) => what.test(x)), `not flagged (${what}): ${JSON.stringify(v)}`);
};
const passes = (src, sites) => assert.deepEqual(check(src, sites), []);

test("the tree passes the gate, every .rs file under both roots read (subdirectories too)", () => {
  const { files, violations: v } = checkTree();
  assert.deepEqual(v, []);
  const paths = Object.keys(files);
  assert.ok(paths.length >= 15, `only ${paths.length} files read`);
  for (const p of ["cloud/src/main.rs", "cloud/src/progress.rs", "backup/src/main.rs", "backup/src/redact.rs", "backup/src/logcap.rs"]) {
    assert.ok(paths.includes(p), `${p} not read`);
  }
});

test("rustFiles recurses into subdirectories", () => {
  const d = mkdtempSync(join(tmpdir(), "scrub-gate-"));
  try {
    mkdirSync(join(d, "src", "deep", "er"), { recursive: true });
    writeFileSync(join(d, "src", "top.rs"), "");
    writeFileSync(join(d, "src", "deep", "er", "x.rs"), "");
    writeFileSync(join(d, "src", "deep", "notes.txt"), "");
    assert.deepEqual(rustFiles(d, "src"), ["src/deep/er/x.rs", "src/top.rs"]);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});

test("scrubbed writes, the helpers, a formatter's write and comments pass", () => {
  const src = `
use std::{
    io::{Read, Write},
};
fn stream(&mut self) {
    let mut w = std::io::BufWriter::new(std::io::stdout().lock()); // scrub-gate: s
}
fn to(w: &mut impl std::io::Write, x: &str) -> std::io::Result<()> { // scrub-gate: t
    write!(w, "{{{}:[", redact::scrub(x))?;
    w.write_all(b",")?;
    w.write_all(redact::scrub(&x).as_bytes())?;
    w.write_all(redact::scrub_json(&json(&item)).as_bytes())?;
    writeln!(w, "{}", crate::redact::scrub_json(&v))?;
    writeln!(w, "{}}}", redact::scrub(x))?;
    writeln!(w, "{} and {}", redact::scrub(x), crate::redact::scrub(x))?;
    w.flush()
}
impl std::fmt::Display for X {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{} {x}", self.0) }
}
    // eprintln!("a comment") and stdout() in a comment
    /// dbg!(doc)
`;
  passes(src, [site("s", "scrubbed"), site("t", "scrubbed")]);
});

test("a print macro anywhere but the two helpers, by its bare name", () => {
  for (const line of [
    `    eprintln!("x {e}");`,
    `    println!("{}", redact::scrub(x));`,
    `    eprint!("x");`,
    `    print!("x");`,
    `    dbg!(x);`,
    `    eprintln !("spaced");`,
    `    eprintln!(\n        "split across lines {}",\n        x);`,
    `use std::eprintln as say;`,
    `use std::eprintln as e;`,
    `macro_rules! p { ($x:expr) => { eprintln!("{}", $x) } }`,
  ]) flags(`fn f() {\n${line}\n}\n`, [], /print macro outside the two helpers|no scrub-gate marker/);
  // (marked as scrubbed does not let a print macro through: only the helpers may print)
  flags(`    eprintln!("{}", redact::scrub(x)); // scrub-gate: s\n`, [site("s", "scrubbed")], /print macro outside the two helpers/);
});

test("any mention of stdout or stderr with no marker: handles, locks, write_all, write_fmt, types, paths, file numbers", () => {
  for (const line of [
    `    let _ = std::io::stderr().lock().write_all(line.as_bytes());`,
    `    std::io::stdout().write_all(&bytes)?;`,
    `    std::io::stdout().write_fmt(format_args!("{why}"))?;`,
    `    let mut e = std::io::stderr().lock();`,
    `    let h: std::io::Stderr = make();`,
    `    use std::io::stderr as quiet;`,
    `    let f = std::fs::File::create("/dev/stderr")?;`,
    `    let f = std::fs::OpenOptions::new().write(true).open("/dev/tty")?;`,
    `    unsafe { libc::write(2, p, n) };`,
    `    let fd = libc::STDERR_FILENO;`,
    `    let f = unsafe { std::fs::File::from_raw_fd(2) };`,
    `    writeln!(stderr, "{}", x)?;`,
  ]) flags(`fn f() {\n${line}\n}\n`, [], /no scrub-gate marker/);
});

test("a generic writer (the io::Write trait outside a use) with no marker", () => {
  flags(`fn to(out: &mut impl Write, x: &str) {}\n`, [], /no scrub-gate marker/);
  flags(`fn to<W: std::io::Write>(out: W) {}\n`, [], /no scrub-gate marker/);
  flags(`    std::io::Write::write_all(&mut f, x)?;\n`, [], /no scrub-gate marker/);
});

test("a renamed binding: its writes are held to the rule wherever they are in the file", () => {
  const s = [site("e", "scrubbed")];
  const bind = `    let mut e = std::io::stderr().lock(); // scrub-gate: e\n`;
  passes(`${bind}    writeln!(e, "{}", redact::scrub(x))?;\n`, s);
  flags(`${bind}    writeln!(e, "{}", x)?;\n`, s, /unscrubbed write: an argument that isn't exactly redact::scrub/);
  flags(`${bind}    e.write_all(x.as_bytes())?;\n`, s, /unscrubbed write: bytes that aren't/);
  flags(`${bind}    std::io::Write::write_all(&mut e, x.as_bytes())?; // scrub-gate: e\n`, s, /unscrubbed write: bytes that aren't/);
  // (a write above the binding's line is held to the rule too: the names are found first)
  flags(`fn g() { e.write(x.as_bytes())?; }\n${bind}`, s, /unscrubbed write/);
});

test("a writer parameter: its writes are held to the rule", () => {
  const s = [site("t", "scrubbed")];
  const sig = `fn to(out: &mut dyn std::io::Write, x: &str) -> std::io::Result<()> { // scrub-gate: t\n`;
  passes(`${sig}    writeln!(out, "{}", redact::scrub(x))\n}\n`, s);
  flags(`${sig}    writeln!(out, "{x}")\n}\n`, s, /a named or inline placeholder/);
  flags(`${sig}    writeln!(out, "{:?}", redact::scrub(x))\n}\n`, s, /a named or inline placeholder/);
  flags(`${sig}    out.write_fmt(format_args!("{}", redact::scrub(x)))\n}\n`, s, /write_fmt/);
});

test("a partly scrubbed write: an extra argument, one unscrubbed, a scrub with more after it, a non-literal format", () => {
  const s = [site("t", "scrubbed")];
  const sig = `fn to(w: &mut impl Write, a: &str, b: &str) -> std::io::Result<()> { // scrub-gate: t\n`;
  flags(`${sig}    writeln!(w, "{} {}", redact::scrub(a), b)\n}\n`, s, /an argument that isn't exactly redact::scrub/);
  flags(`${sig}    writeln!(w, "{}", redact::scrub(a), b)\n}\n`, s, /argument count/);
  flags(`${sig}    writeln!(w, "{}", redact::scrub(a) + b)\n}\n`, s, /an argument that isn't exactly redact::scrub/);
  flags(`${sig}    w.write_all(redact::scrub(a).as_bytes().to_vec().as_slice())\n}\n`, s, /bytes that aren't/);
  flags(`${sig}    writeln!(w, concat!("{}", "{}"), redact::scrub(a), redact::scrub(b))\n}\n`, s, /one plain string literal/);
  flags(`${sig}    writeln!(w,\n        "{}", redact::scrub(a))\n}\n`, s, /split across lines/);
});

test("a streamed JSON item: unscrubbed, or scrubbed as text, fails; through redact::scrub_json passes", () => {
  const s = [site("t", "scrubbed")];
  const sig = `fn stream_to<I>(&mut self, w: &mut impl std::io::Write, json: impl Fn(&I) -> Value) -> Result<u64> { // scrub-gate: t\n`;
  flags(`${sig}    w.write_all(json(&item).to_string().as_bytes())?;\n}\n`, s, /bytes that aren't/);
  flags(`${sig}    w.write_all(redact::scrub(&json(&item).to_string()).as_bytes())?;\n}\n`, s, /JSON text scrubbed whole/);
  flags(`${sig}    writeln!(w, "{}", redact::scrub(&v.to_string()))?;\n}\n`, s, /JSON text scrubbed whole/);
  flags(`${sig}    std::io::Write::write_all(&mut w, redact::scrub(&json(&item).to_string()).as_bytes())?; // scrub-gate: t\n}\n`, s, /JSON text scrubbed whole/);
  passes(`${sig}    w.write_all(redact::scrub_json(&json(&item)).as_bytes())?;\n}\n`, s);
});

test("a line marked scrubbed: every write on it, to any target, is held to the rule", () => {
  flags(`    let _ = writeln!(std::io::stderr(), "[{}] {}", r.level(), redact::scrub(&t)); // scrub-gate: s\n`, [site("s", "scrubbed")], /an argument that isn't exactly/);
  flags(`    let _ = std::io::stderr().lock().write_all(line.as_bytes()); // scrub-gate: s\n`, [site("s", "scrubbed")], /bytes that aren't/);
  passes(`    let _ = writeln!(std::io::stderr(), "{}", redact::scrub(&format!("[{}] {}", r.level(), t))); // scrub-gate: s\n`, [site("s", "scrubbed")]);
});

test("the helpers: exactly two, each exactly the scrubbed form", () => {
  flags(`fn third(l: &str) {\n    eprintln!("{}", redact::scrub(l)); // scrub-gate: h3\n}\n`, [site("h3", "helper")], /not exactly two/);
  const bad = { [F]: HELPERS.replace(`eprintln!("{}", redact::scrub(line));`, `eprintln!("{} {}", redact::scrub(line), more);`) };
  assert.ok(violations(bad, { sites: BASE }).some((x) => /a helper that isn't exactly/.test(x)));
  const one = { [F]: HELPERS.replace(" // scrub-gate: say-out", "") };
  assert.ok(violations(one, { sites: BASE }).some((x) => /not exactly two/.test(x)));
});

test("markers: unknown, another file's, on a line with nothing to mark, or not in the one form", () => {
  flags(`    std::io::stdout().write_all(&b)?; // scrub-gate: nope\n`, [], /isn't in the inventory/);
  const other = { id: "o", file: "backup/src/b.rs", treatment: "bytes", why: "a reviewed reason here", coverage: ["row:x"] };
  const v = violations({ [F]: HELPERS + `    std::io::stdout().write_all(&b)?; // scrub-gate: o\n`, "backup/src/b.rs": "" }, { sites: [...BASE, other] });
  assert.ok(v.some((x) => /belongs to backup\/src\/b.rs/.test(x)), JSON.stringify(v));
  flags(`    let x = 1; // scrub-gate: s\n`, [site("s", "scrubbed")], /nothing to mark/);
  flags(`    std::io::stdout().write_all(&b)?; // scrub-gate: the file's own bytes\n`, [site("the", "bytes")], /isn't `\/\/ scrub-gate: <id>`/);
});

test("the inventory: every entry used, a known treatment, a reason, coverage that exists", () => {
  flags(``, [site("unused", "scrubbed")], /unused marks no line/);
  flags(`    std::io::stdout().write_all(&b)?; // scrub-gate: b\n`, [site("b", "raw")], /treatment raw/);
  flags(`    std::io::stdout().write_all(&b)?; // scrub-gate: b\n`, [site("b", "bytes", { why: "" })], /no reason/);
  flags(`    std::io::stdout().write_all(&b)?; // scrub-gate: b\n`, [site("b", "bytes", { coverage: [] })], /no coverage/);
  const v = check(`    std::io::stdout().write_all(&b)?; // scrub-gate: b\n`, [site("b", "bytes")], (ref) => ref !== "row:x");
  assert.ok(v.some((x) => /coverage row:x not found/.test(x)), JSON.stringify(v));
  flags(``, [site("say-err", "helper")], /a missing or repeated id/);
  // (bytes and not-output lines may write raw, which is what the reason is for)
  passes(`    std::io::stdout().write_all(&bytes)?; // scrub-gate: b\n`, [site("b", "bytes")]);
});
