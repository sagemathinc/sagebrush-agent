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
    let _ = writeln!(std::io::stderr(), "{}", redact::scrub(line)); // scrub-gate: say-err
}
pub(crate) fn say_out(line: &str) {
    let said = writeln!(std::io::stdout(), "{}", redact::scrub(line)); // scrub-gate: say-out
}
`;
const site = (id, treatment, extra = {}) => ({ id, file: F, treatment, why: "a reviewed reason for this site", coverage: ["row:x"], ...extra });
const BASE = [site("say-err", "helper"), site("say-out", "helper")];
const check = (src, sites = [], exists = () => true) => violations({ [F]: HELPERS + src }, { sites: [...BASE, ...sites] }, exists);
const flags = (src, sites, what) => {
  const v = check(src, sites);
  assert.ok(v.some((x) => what.test(x)), `not flagged (${what}) in:\n${src}\n${JSON.stringify(v)}`);
};
const passes = (src, sites) => assert.deepEqual(check(src, sites), [], src);
const S = (id = "s") => [site(id, "scrubbed")];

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

test("scrubbed writes (one line or wrapped by the formatter), the helpers, a formatter's write, use groups and comments pass", () => {
  const src = `
use std::{
    io::{Read, Write},
};
fn stream(&mut self) {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock()); // scrub-gate: s
    self.to(&mut out, "x")?;
    out.flush()
}
fn to(out: &mut impl std::io::Write, x: &str) -> std::io::Result<()> { // scrub-gate: t
    write!(out, "{{{}:[", redact::scrub(x))?;
    out.write_all(b",")?;
    out.write_all(redact::scrub(&x).as_bytes())?;
    out.write_all(redact::scrub_json(&json(&item)).as_bytes())?;
    writeln!(out, "{}}}", redact::scrub(x))?;
    writeln!(out, "{} and {}", redact::scrub(x), crate::redact::scrub_json(&v))?;
    writeln!(
        out,
        "{}",
        redact::scrub(&format!("a long line the formatter wrapped: {x}"))
    )?;
    out
        .write_all(redact::scrub(x).as_bytes())?;
    out.flush()
}
fn hook() {
    std::panic::set_hook(Box::new(|info| {
        let _ = writeln!(std::io::stderr(), "{}", redact::scrub_or(&panic_text(info), WITHHELD)); // scrub-gate: h
    }));
}
impl std::fmt::Display for X {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{} {x}", self.0) }
}
    // eprintln!("a comment") and stdout() in a comment; "// not a comment" below is a string
    /// dbg!(doc)
    /* a block comment: std::io::stderr().write_all(raw) */
fn s() -> &'static str { "http://x//y" }
`;
  passes(src, [site("s", "scrubbed"), site("t", "scrubbed"), site("h", "scrubbed")]);
});

test("a print macro anywhere, by its bare name", () => {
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
  ]) flags(`fn f() {\n${line}\n}\n`, [], /a print macro/);
  // (no mark lets a print macro through)
  flags(`fn f() {\n    eprintln!("{}", redact::scrub(x)); // scrub-gate: s\n}\n`, S(), /a print macro/);
  flags(`fn f() {\n    eprintln!("{}", redact::scrub(x)); // scrub-gate: h3\n}\n`, [site("h3", "helper")], /a print macro/);
});

test("any mention of stdout or stderr, a raw descriptor or a raw write, with no marker", () => {
  for (const line of [
    `    let _ = std::io::stderr().lock().write_all(line.as_bytes());`,
    `    std::io::stdout().write_all(&bytes)?;`,
    `    std::io::stdout().write_fmt(format_args!("{why}"))?;`,
    `    let mut e = std::io::stderr().lock();`,
    `    let h: std::io::Stderr = make();`,
    `    use std::io::stderr as quiet;`,
    `    let f = std::fs::File::create("/dev/stderr")?;`,
    `    let f = std::fs::OpenOptions::new().write(true).open("/dev/tty")?;`,
    `    let f = std::fs::OpenOptions::new().write(true).open("/proc/self/fd/2")?;`,
    `    unsafe { libc::write(2, p, n) };`,
    `    unsafe { libc::dprintf(2, p) };`,
    `    nix::unistd::write(fd, raw)?;`,
    `    rustix::io::write(fd, raw)?;`,
    `    let fd = libc::STDERR_FILENO;`,
    `    let fd = 2 as RawFd;`,
    `    let f = unsafe { std::fs::File::from_raw_fd(fd) };`,
    `    let b = unsafe { BorrowedFd::borrow_raw(fd) };`,
    `    writeln!(stderr, "{}", x)?;`,
  ]) flags(`fn f() {\n${line}\n}\n`, [], /no scrub-gate marker/);
});

test("a generic writer (the io::Write trait outside a use) with no marker", () => {
  flags(`fn to(out: &mut impl Write, x: &str) {}\n`, [], /no scrub-gate marker/);
  flags(`fn to<W: std::io::Write>(out: W) {}\n`, [], /no scrub-gate marker/);
  flags(`fn f() {\n    std::io::Write::write_all(&mut f, x)?;\n}\n`, [], /no scrub-gate marker/);
});

test("a renamed binding: its writes are held to the rule wherever they are in the file", () => {
  const bind = `fn f() {\n    let mut e = std::io::stderr().lock(); // scrub-gate: s\n`;
  passes(`${bind}    writeln!(e, "{}", redact::scrub(x))?;\n}\n`, S());
  flags(`${bind}    writeln!(e, "{}", x)?;\n}\n`, S(), /unscrubbed write: an argument that isn't exactly/);
  flags(`${bind}    e.write_all(x.as_bytes())?;\n}\n`, S(), /unscrubbed write: bytes that aren't/);
  flags(`${bind}    std::io::Write::write_all(&mut e, x.as_bytes())?;\n}\n`, S(), /unscrubbed write: bytes that aren't/);
  // (a write above the binding's line is held to the rule too: the names are found first)
  flags(`fn g() { e.write(x.as_bytes())?; }\n${bind}}\n`, S(), /unscrubbed write/);
});

test("writer parameters of every form the gate follows: their writes are held to the rule", () => {
  for (const sig of [
    `fn to(out: &mut dyn std::io::Write, x: &str) -> std::io::Result<()> { // scrub-gate: s`,
    `fn to(mut out: impl Write, x: &str) -> std::io::Result<()> { // scrub-gate: s`,
    `fn to<W: Write>(out: &mut W, x: &str) -> std::io::Result<()> { // scrub-gate: s`,
    `fn to<W: std::io::Write + Send>(mut out: W, x: &str) -> std::io::Result<()> { // scrub-gate: s`,
    `fn to<W>(out: &mut W, x: &str) -> std::io::Result<()> where W: Write { // scrub-gate: s`,
  ]) {
    passes(`${sig}\n    writeln!(out, "{}", redact::scrub(x))\n}\n`, S());
    flags(`${sig}\n    writeln!(out, "{x}")\n}\n`, S(), /a named or inline placeholder/);
    flags(`${sig}\n    out.write_all(x.as_bytes())\n}\n`, S(), /bytes that aren't/);
  }
  flags(`fn to(out: &mut dyn Write) { // scrub-gate: s\n    writeln!(out, "{:?}", redact::scrub(x))\n}\n`, S(), /a named or inline placeholder/);
  flags(`fn to(out: &mut dyn Write) { // scrub-gate: s\n    out.write_fmt(format_args!("{}", redact::scrub(x)))\n}\n`, S(), /write_fmt/);
});

test("a scrubbed-marked site the gate can't follow fails: fields, tuples, closures, a handle passed on, io::copy, and more", () => {
  for (const src of [
    // (a field assigned a handle, written elsewhere)
    `fn f(&mut self) {\n    self.out = Box::new(std::io::stdout()); // scrub-gate: s\n    self.out.write_all(raw)?;\n}\n`,
    // (a tuple let)
    `fn f() {\n    let (n, mut e) = (1, std::io::stderr()); // scrub-gate: s\n    e.write_all(raw)?;\n}\n`,
    // (io::copy to a handle)
    `fn f() {\n    std::io::copy(&mut r, &mut std::io::stdout())?; // scrub-gate: s\n}\n`,
    // (a handle passed to a function)
    `fn f() {\n    emit(std::io::stdout().lock(), raw); // scrub-gate: s\n}\n`,
    // (a closure taking a writer)
    `fn f() {\n    let w = |o: &mut dyn Write| writeln!(o, "{raw}"); // scrub-gate: s\n}\n`,
    // (a binding to something other than a handle)
    `fn f() {\n    let mut e = make_writer(std::io::stderr()); // scrub-gate: s\n}\n`,
    // (a boxed writer parameter, and a writer returned)
    `fn f(out: Box<dyn Write>) { // scrub-gate: s\n}\n`,
    `fn f(x: &str) -> impl Write { // scrub-gate: s\n    std::io::stdout()\n}\n`,
    // (a writer parameter beside an untracked one)
    `fn f(out: &mut impl Write, (a, b): (&mut dyn Write, u8)) { // scrub-gate: s\n}\n`,
    // (two writes in one statement)
    `fn f() {\n    let _ = (writeln!(std::io::stderr(), "{}", redact::scrub(a)), writeln!(std::io::stderr(), "{}", b)); // scrub-gate: s\n}\n`,
    // (a write to something that isn't a handle)
    `fn f() {\n    writeln!(get_out(), "{}", redact::scrub(a))?; // scrub-gate: s\n}\n`,
  ]) flags(src, S(), /can't follow|unscrubbed write/);
});

test("a tracked writer used any other way fails: copied into, moved, or passed to a function that isn't a marked one", () => {
  const bind = `fn f() {\n    let mut out = std::io::stdout().lock(); // scrub-gate: s\n`;
  flags(`${bind}    std::io::copy(&mut r, &mut out)?;\n}\n`, S(), /tracked writer out used where the gate can't follow/);
  flags(`${bind}    let other = out;\n}\n`, S(), /tracked writer out used where the gate can't follow/);
  flags(`${bind}    emit(&mut out, raw);\n}\n`, S(), /tracked writer out used where the gate can't follow/);
  // (an alias of it, written raw or with write_fmt; serde_json::to_writer into it)
  flags(`${bind}    let alias = &mut out;\n    writeln!(alias, "{}", raw)?;\n}\n`, S(), /tracked writer out used where the gate can't follow/);
  flags(`${bind}    let alias = &mut *out;\n    alias.write_fmt(format_args!("{}", raw))?;\n}\n`, S(), /tracked writer out used where the gate can't follow/);
  flags(`${bind}    serde_json::to_writer(&mut out, &v)?;\n}\n`, S(), /tracked writer out used where the gate can't follow/);
  flags(`fn f(v: &Value) {\n    let _ = serde_json::to_writer(std::io::stdout(), v);\n}\n`, [], /no scrub-gate marker/);
  flags(`fn f(m: &str) {\n    let _ = writeln!(\n        std::io::stderr(),\n        "{m}"\n    );\n}\n`, [], /no scrub-gate marker/);
  // (passed to this file's marked function: followed)
  passes(`${bind}    emit(&mut out, "x")?;\n    out.flush()\n}\nfn emit(out: &mut impl Write, x: &str) -> std::io::Result<()> { // scrub-gate: t\n    writeln!(out, "{}", redact::scrub(x))\n}\n`, [site("s", "scrubbed"), site("t", "scrubbed")]);
});

test("a write the formatter wrapped across lines is read whole: unscrubbed fails, scrubbed passes", () => {
  const sig = `fn to(out: &mut impl Write, raw: &str) -> std::io::Result<()> { // scrub-gate: s\n`;
  flags(`${sig}    writeln!(\n        out,\n        "{}",\n        raw\n    )\n}\n`, S(), /unscrubbed write: an argument that isn't exactly/);
  flags(`${sig}    writeln!(out,\n        "{} {}", redact::scrub(a),\n        raw)\n}\n`, S(), /unscrubbed write: an argument that isn't exactly/);
  flags(`${sig}    out\n        .write_all(raw.as_bytes())\n}\n`, S(), /unscrubbed write: bytes that aren't/);
  flags(`${sig}    writeln!(\n        out, "{raw}")\n}\n`, S(), /a named or inline placeholder/);
  passes(`${sig}    writeln!(\n        out,\n        "{}",\n        redact::scrub(raw)\n    )?;\n    out\n        .write_all(redact::scrub(raw).as_bytes())\n}\n`, S());
});

test("a partly scrubbed write: an extra argument, one unscrubbed, a scrub with more after it, a non-literal format", () => {
  const sig = `fn to(w: &mut impl Write, a: &str, b: &str) -> std::io::Result<()> { // scrub-gate: s\n`;
  flags(`${sig}    writeln!(w, "{} {}", redact::scrub(a), b)\n}\n`, S(), /an argument that isn't exactly/);
  flags(`${sig}    writeln!(w, "{}", redact::scrub(a), b)\n}\n`, S(), /argument count/);
  flags(`${sig}    writeln!(w, "{}", redact::scrub(a) + b)\n}\n`, S(), /an argument that isn't exactly/);
  flags(`${sig}    w.write_all(redact::scrub(a).as_bytes().to_vec().as_slice())\n}\n`, S(), /bytes that aren't/);
  flags(`${sig}    writeln!(w, concat!("{}", "{}"), redact::scrub(a), redact::scrub(b))\n}\n`, S(), /one plain string literal/);
  // (scrub_or's fallback must be a constant: a variable could carry the text)
  flags(`${sig}    writeln!(w, "{}", redact::scrub_or(a, b))\n}\n`, S(), /an argument that isn't exactly/);
});

test("a streamed JSON item: unscrubbed, or scrubbed as text, fails; through redact::scrub_json passes", () => {
  const sig = `fn stream_to<I>(&mut self, w: &mut impl std::io::Write, json: impl Fn(&I) -> Value) -> Result<u64> { // scrub-gate: s\n`;
  flags(`${sig}    w.write_all(json(&item).to_string().as_bytes())?;\n}\n`, S(), /bytes that aren't/);
  flags(`${sig}    w.write_all(redact::scrub(&json(&item).to_string()).as_bytes())?;\n}\n`, S(), /JSON text scrubbed whole/);
  flags(`${sig}    writeln!(w, "{}", redact::scrub(&v.to_string()))?;\n}\n`, S(), /JSON text scrubbed whole/);
  flags(`${sig}    std::io::Write::write_all(&mut w, redact::scrub(&json(&item).to_string()).as_bytes())?;\n}\n`, S(), /JSON text scrubbed whole/);
  passes(`${sig}    w.write_all(redact::scrub_json(&json(&item)).as_bytes())?;\n}\n`, S());
});

test("a scrubbed write's own arguments may not reach another sink: a block, a closure or a match arm inside the scrub call", () => {
  for (const arg of [
    `redact::scrub(&{ std::io::stdout().write_all(raw).ok(); String::new() })`,
    `redact::scrub(&(|| { let _ = unsafe { libc::write(2, p, n) }; String::new() })())`,
    `redact::scrub(&match k { 0 => { let _ = unsafe { std::fs::File::from_raw_fd(2) }.write_all(raw); String::new() } _ => t })`,
    `redact::scrub(&{ let _ = std::process::Command::new("sh").status(); t })`,
  ]) flags(`fn f() {\n    let _ = writeln!(std::io::stderr(), "{}", ${arg}); // scrub-gate: s\n}\n`, S(), /a scrubbed write whose arguments reach another sink/);
});

test("a child process (it inherits stdout and stderr) and a scrubber defined anywhere but redact.rs", () => {
  flags(`fn f() {\n    let _ = std::process::Command::new("x").status();\n}\n`, [], /no scrub-gate marker/);
  flags(`fn f() {\n    let c = Command::new("x").stdout(Stdio::inherit()).spawn();\n}\n`, [], /no scrub-gate marker/);
  flags(`mod redact {\n    pub fn scrub(s: &str) -> String { s.to_string() }\n}\n`, [], /a scrubber defined outside backup\/src\/redact.rs/);
  flags(`use crate::passthrough as redact;\n`, [], /a scrubber defined outside backup\/src\/redact.rs/);
  flags(`fn scrub_json(v: &Value) -> String { v.to_string() }\n`, [], /a scrubber defined outside backup\/src\/redact.rs/);
});

test("the redact module: sb-cloud's carries exactly the backup crate's path, the backup binary's none, no other file declares one", () => {
  const H = HELPERS;
  const at = (path, src) => violations({ [F]: H, [path]: src }, { sites: BASE });
  assert.deepEqual(at("cloud/src/main.rs", `#[path = "../../backup/src/redact.rs"]\n#[allow(dead_code)]\nmod redact;\n`), []);
  assert.deepEqual(at("backup/src/main.rs", `mod redact;\n`), []);
  for (const [path, src, what] of [
    ["cloud/src/main.rs", `#[path = "../../backup/src/redact_passthrough.rs"]\nmod redact;\n`, /isn't exactly/],
    ["cloud/src/main.rs", `mod redact;\n`, /isn't exactly/],
    ["backup/src/main.rs", `#[path = "elsewhere.rs"]\nmod redact;\n`, /no #\[path\]/],
    ["cloud/src/prune.rs", `#[path = "../../backup/src/redact.rs"]\nmod redact;\n`, /declared outside the two binaries/],
  ]) assert.ok(at(path, src).some((x) => what.test(x)), `${path}: ${src}`);
});

test("a single scrubbed-marked write to a handle is held to the rule", () => {
  flags(`fn f() {\n    let _ = writeln!(std::io::stderr(), "[{}] {}", r.level(), redact::scrub(&t)); // scrub-gate: s\n}\n`, S(), /an argument that isn't exactly/);
  flags(`fn f() {\n    let _ = std::io::stderr().lock().write_all(line.as_bytes()); // scrub-gate: s\n}\n`, S(), /bytes that aren't/);
  passes(`fn f() {\n    let _ = writeln!(std::io::stderr(), "{}", redact::scrub(&format!("[{}] {}", r.level(), t))); // scrub-gate: s\n}\n`, S());
  passes(`fn f() {\n    let _ = std::io::stderr().lock().write_all(redact::scrub(&t).as_bytes()); // scrub-gate: s\n}\n`, S());
});

test("the helpers: exactly two, each exactly the scrubbed form", () => {
  flags(`fn third(l: &str) {\n    let _ = writeln!(std::io::stderr(), "{}", redact::scrub(l)); // scrub-gate: h3\n}\n`, [site("h3", "helper")], /not exactly two/);
  for (const [was, now] of [
    [`"{}", redact::scrub(line)); // scrub-gate: say-err`, `"{} {}", redact::scrub(line), more); // scrub-gate: say-err`],
    [`"{}", redact::scrub(line)); // scrub-gate: say-out`, `"{}", line); // scrub-gate: say-out`],
    [`let _ = writeln!(std::io::stderr(), "{}", redact::scrub(line));`, `eprintln!("{}", redact::scrub(line));`],
    [`let said = writeln!(std::io::stdout(),`, `let _ = writeln!(std::io::stdout(),`],
  ]) {
    assert.ok(HELPERS.includes(was), was);
    assert.ok(violations({ [F]: HELPERS.replace(was, now) }, { sites: BASE }).some((x) => /a helper that isn't exactly/.test(x)), now);
  }
  const one = { [F]: HELPERS.replace(" // scrub-gate: say-out", "") };
  assert.ok(violations(one, { sites: BASE }).some((x) => /not exactly two/.test(x)));
});

test("markers: unknown, another file's, nothing to mark, not in the one form, not where the statement begins", () => {
  flags(`fn f() {\n    std::io::stdout().write_all(&b)?; // scrub-gate: nope\n}\n`, [], /isn't in the inventory/);
  const other = { id: "o", file: "backup/src/b.rs", treatment: "bytes", why: "a reviewed reason here", coverage: ["row:x"], code: "x" };
  const v = violations({ [F]: HELPERS + `fn f() {\n    std::io::stdout().write_all(&b)?; // scrub-gate: o\n}\n`, "backup/src/b.rs": "" }, { sites: [...BASE, other] });
  assert.ok(v.some((x) => /belongs to backup\/src\/b.rs/.test(x)), JSON.stringify(v));
  flags(`fn f() {\n    let x = 1; // scrub-gate: s\n}\n`, S(), /nothing to mark/);
  flags(`fn f() {\n    std::io::stdout().write_all(&b)?; // scrub-gate: the file's own bytes\n}\n`, [site("the", "bytes", { code: "x" })], /isn't `\/\/ scrub-gate: <id>`/);
  flags(`fn f() {\n    let _ = writeln!(\n        std::io::stderr(), "{}", redact::scrub(x)); // scrub-gate: s\n}\n`, S(), /not on the line its statement begins/);
  flags(`fn f() {\n    // scrub-gate: s\n    std::io::stdout().write_all(&b)?;\n}\n`, S(), /a marker on a line with no code/);
});

test("one reviewed site per id, and a raw site bound to its exact code", () => {
  const cat = `    std::io::stdout().write_all(&bytes)?; // scrub-gate: b\n`;
  const B = [site("b", "bytes", { code: "std::io::stdout().write_all(&bytes)?;" })];
  passes(`fn f() {\n${cat}}\n`, B);
  // (a duplicate marker: the second site was never reviewed)
  flags(`fn f() {\n${cat}${cat}}\n`, B, /marks 2 statements/);
  // (the raw site changed, the inventory not)
  flags(`fn f() {\n    std::io::stdout().write_all(&secret_bytes)?; // scrub-gate: b\n}\n`, B, /isn't the code the inventory allows/);
  // (another statement on the exception's line is read like any other)
  flags(`fn f() {\n    std::io::stdout().write_all(&bytes)?; eprintln!("{s}"); // scrub-gate: b\n}\n`, B, /a print macro/);
  // (a not-output site naming a handle)
  flags(`fn f() {\n    let mut f = std::io::stdout(); // scrub-gate: n\n}\n`, [site("n", "not-output", { code: "let mut f = std::io::stdout();" })], /a not-output site that names stdout/);
  flags(`fn f() {\n${cat}}\n`, [site("b", "bytes")], /without the code it allows/);
});

test("the inventory: every entry used, a known treatment, a reason, coverage that exists", () => {
  flags(``, [site("unused", "scrubbed")], /unused marks no statement/);
  const raw = `fn f() {\n    std::io::stdout().write_all(&b)?; // scrub-gate: b\n}\n`;
  const code = "std::io::stdout().write_all(&b)?;";
  flags(raw, [site("b", "raw", { code })], /treatment raw/);
  flags(raw, [site("b", "bytes", { why: "", code })], /no reason/);
  flags(raw, [site("b", "bytes", { coverage: [], code })], /no coverage/);
  const v = check(raw, [site("b", "bytes", { code })], (ref) => ref !== "row:x");
  assert.ok(v.some((x) => /coverage row:x not found/.test(x)), JSON.stringify(v));
  flags(``, [site("say-err", "helper")], /a missing or repeated id/);
  passes(raw, [site("b", "bytes", { code })]);
});
