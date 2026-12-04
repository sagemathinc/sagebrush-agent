// scripts/user-install.sh, the user-mode host's install (the boot-install plan's item (a); the security review's B1-B4 and S1-S6):
// from local files each with its sha256, into a prefix, fetching nothing. Fixture artifacts stand in for Node, the agent
// bundle and the engine; every refusal leaves the prefix as it was and no staging behind. The root rows run only with
// SB_TEST_SUDO=1 and passwordless sudo (CI's ubuntu test job).

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, readlinkSync, statSync, symlinkSync, writeFileSync, linkSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { tmpDir } from "./tmp-dirs.mjs";

const SCRIPT = new URL("../scripts/user-install.sh", import.meta.url).pathname;
const linux = process.platform === "linux";
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const tar = (args, cwd) => { const r = spawnSync("tar", args, { cwd, encoding: "utf8" }); assert.equal(r.status, 0, r.stderr); };

/** Fixture artifacts in a fresh directory: a "Node" tarball (bin/node a shell script), an agent bundle and an engine. */
function fixtures({ bundleEdit, nodeEdit, pin } = {}) {
  const root = tmpDir("sb-user-install-");
  const src = join(root, "src");
  mkdirSync(join(src, "node-v0-linux-x64", "bin"), { recursive: true });
  mkdirSync(join(src, "node-v0-linux-x64", "lib"), { recursive: true });
  writeFileSync(join(src, "node-v0-linux-x64", "bin", "node"), "#!/bin/sh\necho v0.0.0-fixture\n", { mode: 0o755 });
  writeFileSync(join(src, "node-v0-linux-x64", "lib", "npm-cli.js"), "");
  symlinkSync("../lib/npm-cli.js", join(src, "node-v0-linux-x64", "bin", "npm"));
  nodeEdit?.(join(src, "node-v0-linux-x64"));
  const engine = join(root, "engine");
  writeFileSync(engine, randomBytes(4096));
  const p = join(src, "package");
  for (const d of ["bin", "lib/fleet/host", "node_modules/dep", "node_modules/.bin"]) mkdirSync(join(p, d), { recursive: true });
  writeFileSync(join(p, "bin", "sagebrush-agent.mjs"), "console.log('agent');\n");
  writeFileSync(join(p, "lib/fleet/host/backup.sha256"), `${pin ?? sha(engine)}  sagebrush-agent-backup\n`);
  writeFileSync(join(p, "node_modules/dep/index.js"), "");
  symlinkSync("../dep/index.js", join(p, "node_modules/.bin/dep"));
  bundleEdit?.(p);
  const node = join(root, "node-v0-linux-x64.tar.gz"), bundle = join(root, "bundle.tgz");
  tar(["-czf", node, "node-v0-linux-x64"], src);
  tar(["-czf", bundle, "package"], src);
  const prefix = join(root, "opt", "sb");
  mkdirSync(join(root, "opt"));
  return { root, node, bundle, engine, prefix };
}
const args = (f, o = {}) => ["--node", o.node ?? f.node, o.nodeSha ?? sha(f.node), "--bundle", o.bundle ?? f.bundle, o.bundleSha ?? sha(f.bundle),
  "--engine", o.engine ?? f.engine, o.engineSha ?? sha(f.engine), "--prefix", o.prefix ?? f.prefix];
const run = (a, { sudo = false, env } = {}) => spawnSync(sudo ? "sudo" : "sh", sudo ? ["-n", "/bin/sh", SCRIPT, ...a] : [SCRIPT, ...a], { encoding: "utf8", ...(env ? { env: { ...process.env, ...env } } : {}) });
const leftovers = (prefix) => (existsSync(prefix) ? readdirSync(prefix).filter((n) => n.startsWith(".install-")) : []);
const refused = (r, re) => { assert.equal(r.status, 1, r.stdout + r.stderr); assert.match(r.stderr, re); assert.equal(r.stderr.trim().split("\n").length, 1, "one line"); };

test("installs Node, the agent with the engine as its bin/sagebrush-agent-backup, and a launcher; no group or other write; no staging left", { skip: !linux }, () => {
  const f = fixtures();
  const r = run(args(f));
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /installed node v0\.0\.0-fixture/);
  assert.equal(readFileSync(join(f.prefix, "sagebrush-agent/bin/sagebrush-agent-backup")).equals(readFileSync(f.engine)), true);
  assert.equal(statSync(join(f.prefix, "sagebrush-agent/bin/sagebrush-agent-backup")).mode & 0o777, 0o755);
  assert.equal(readlinkSync(join(f.prefix, "node/bin/npm")), "../lib/npm-cli.js", "relative links inside the tree are kept");
  const launcher = readFileSync(join(f.prefix, "bin/sagebrush-agent"), "utf8");
  assert.match(launcher, new RegExp(`exec "${f.prefix}/node/bin/node" "${f.prefix}/sagebrush-agent/bin/sagebrush-agent.mjs" "\\$@"`));
  for (const p of ["node", "node/bin/node", "sagebrush-agent", "sagebrush-agent/node_modules/dep/index.js", "bin", "bin/sagebrush-agent", "."]) {
    assert.equal(statSync(join(f.prefix, p)).mode & 0o022, 0, p);
  }
  assert.deepEqual(leftovers(f.prefix), []);
});

test("a reinstall replaces each part by rename; a failed one leaves the installed parts exactly as they were", { skip: !linux }, () => {
  const f = fixtures();
  assert.equal(run(args(f)).status, 0);
  writeFileSync(join(f.prefix, "sagebrush-agent", "OLD"), "x");
  assert.equal(run(args(f)).status, 0);
  assert.ok(!existsSync(join(f.prefix, "sagebrush-agent", "OLD")), "the previous install is gone after the rename");
  writeFileSync(join(f.prefix, "sagebrush-agent", "KEEP"), "x");
  const r = run(args(f, { bundleSha: "0".repeat(64) }));
  refused(r, /agent bundle|bundle\.tgz.*sha256|sha256/);
  assert.ok(existsSync(join(f.prefix, "sagebrush-agent", "KEEP")), "untouched by the failed install");
  assert.deepEqual(leftovers(f.prefix), []);
});

test("S2: each input's sha256, of the copy it uses; a mismatch in any of the three is refused", { skip: !linux }, () => {
  const f = fixtures();
  for (const o of [{ nodeSha: "1".repeat(64) }, { bundleSha: "2".repeat(64) }, { engineSha: "3".repeat(64) }]) {
    const r = run(args(f, o));
    refused(r, /^user-install: hash_mismatch: .*sha256 [0-9a-f]{64}, expected/);
    assert.ok(!existsSync(join(f.prefix, "node")) && !existsSync(join(f.prefix, "sagebrush-agent")), JSON.stringify(o));
    assert.deepEqual(leftovers(f.prefix), []);
  }
  refused(run(args(f, { nodeSha: "ABC" })), /^user-install: usage: .*64 lowercase hex/);
});

test("S2: an input that is a link, or not a regular file, is refused", { skip: !linux }, () => {
  const f = fixtures();
  const link = join(f.root, "bundle-link.tgz");
  symlinkSync(f.bundle, link);
  refused(run(args(f, { bundle: link })), /^user-install: not_regular: not a regular file \(or a link\)/);
  refused(run(args(f, { engine: f.root })), /not a regular file/);
});

test("S3: a tarball with an escaping link, an absolute link, a hard link, a FIFO, a setuid file or a .. name is refused, and nothing is installed", { skip: !linux }, () => {
  const cases = [
    ["a link out of the tree", { bundleEdit: (p) => symlinkSync("../../../../etc/passwd", join(p, "node_modules/.bin/evil")) }],
    ["an absolute link", { bundleEdit: (p) => symlinkSync("/etc/passwd", join(p, "node_modules/.bin/abs")) }],
    ["not a file, directory or link", { bundleEdit: (p) => linkSync(join(p, "node_modules/dep/index.js"), join(p, "node_modules/dep/again.js")) }],
    ["not a file, directory or link", { nodeEdit: (n) => spawnSync("mkfifo", [join(n, "fifo")]) }],
    ["setuid or setgid", { bundleEdit: (p) => { writeFileSync(join(p, "bin/su"), ""); chmodSync(join(p, "bin/su"), 0o4755); } }],
  ];
  for (const [why, o] of cases) {
    const f = fixtures(o);
    const r = run(args(f));
    refused(r, new RegExp(`^user-install: unsafe_member: .*${why.replace(/[()]/g, "\\$&")}`));
    assert.ok(!existsSync(join(f.prefix, "sagebrush-agent")), why);
    assert.deepEqual(leftovers(f.prefix), [], why);
  }
  // (a member named ../x: refused from the listing, before anything is extracted)
  const f = fixtures();
  writeFileSync(join(f.root, "x"), "x");
  tar(["-czPf", join(f.root, "dotdot.tgz"), "--transform", "s,^,package/../,", "x"], f.root);
  refused(run(args(f, { bundle: join(f.root, "dotdot.tgz"), bundleSha: sha(join(f.root, "dotdot.tgz")) })), /^user-install: unsafe_member: .*unsafe member name/);
});

test("B4: the engine must be the bundle's own pin; a bundle without node_modules is not a bundle", { skip: !linux }, () => {
  const f = fixtures({ pin: "f".repeat(64) });
  refused(run(args(f)), /^user-install: engine_pin: .*is not the bundle's pin/);
  const g = fixtures({ bundleEdit: (p) => spawnSync("rm", ["-rf", join(p, "node_modules")]) });
  refused(run(args(g)), /^user-install: not_a_bundle: .*no node_modules/);
});

test("the prefix: absolute, no . or .. component, not /", { skip: !linux }, () => {
  const f = fixtures();
  refused(run(args(f, { prefix: "rel/dir" })), /^user-install: usage: .*absolute/);
  refused(run(args(f, { prefix: `${f.root}/opt/../sb` })), /\. or \.\./);
  refused(run(["--node", f.node, sha(f.node)]), /usage/);
});

test("a prefix under a symlinked directory installs: links in the tree are checked against the tree's real path (security review N1)", { skip: !linux }, () => {
  const f = fixtures();
  // (a link above the prefix's parent, as macOS's /var or a linked home; the parent itself must not be a link)
  mkdirSync(join(f.root, "real", "sub"), { recursive: true });
  symlinkSync(join(f.root, "real"), join(f.root, "lnk"));
  const prefix = join(f.root, "lnk", "sub", "sb");
  const r = run(args(f, { prefix }));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(readlinkSync(join(f.root, "real", "sub", "sb", "node/bin/npm")), "../lib/npm-cli.js");
  assert.ok(existsSync(join(f.root, "real", "sub", "sb", "sagebrush-agent/node_modules/.bin/dep")));
});

test("the prefix holds only characters that mean nothing to sh in the launcher (security review N2)", { skip: !linux }, () => {
  const f = fixtures();
  for (const bad of ['sb"x', "sb$x", "sb`x", "sb\\x", "sb x", "sb;x"]) refused(run(args(f, { prefix: join(f.root, "opt", bad) })), /^user-install: usage: --prefix may hold only/);
  assert.equal(run(args(f, { prefix: join(f.root, "opt", "s-b_1.2+x") })).status, 0);
});

test("a damaged tarball (its hash right, its bytes cut short) is extract_failed, in one line with tar's own last word", { skip: !linux }, () => {
  const f = fixtures();
  const cut = join(f.root, "cut.tgz");
  writeFileSync(cut, readFileSync(f.bundle).subarray(0, 200));
  refused(run(args(f, { bundle: cut, bundleSha: sha(cut) })), /^user-install: extract_failed: agent bundle: /);
  assert.deepEqual(leftovers(f.prefix), []);
});

test("a part that can't be moved into place puts the previous one back (security review N3)", { skip: !linux }, () => {
  const f = fixtures();
  assert.equal(run(args(f)).status, 0);
  writeFileSync(join(f.prefix, "sagebrush-agent", "PREVIOUS"), "x");
  const r = run(args(f), { env: { SB_USER_INSTALL_TEST_FAIL_PLACE: "sagebrush-agent" } });
  refused(r, /^user-install: io: can't move sagebrush-agent into place; the previous install is back/);
  assert.ok(existsSync(join(f.prefix, "sagebrush-agent", "PREVIOUS")), "the previous install is in place");
  assert.deepEqual(leftovers(f.prefix), []);
});


/** The installed Node's version, as its bin/node prints it. */
const nodeVersion = (prefix) => spawnSync(join(prefix, "node/bin/node"), [], { encoding: "utf8" }).stdout.trim();
const version = (v) => ({ nodeEdit: (n) => writeFileSync(join(n, "bin", "node"), `#!/bin/sh\necho ${v}\n`, { mode: 0o755 }) });

test("review 1: a part that fails to move in after others have moved puts EVERY previous part back (here the launcher's directory is read-only)", { skip: !linux || process.getuid() === 0 }, () => {
  const f = fixtures();
  assert.equal(run(args(f)).status, 0);
  writeFileSync(join(f.prefix, "sagebrush-agent", "PREVIOUS"), "x");
  const g = fixtures(version("v1.0.0-fixture"));
  chmodSync(join(f.prefix, "bin"), 0o555);
  try {
    const r = run(args(g, { prefix: f.prefix }));
    refused(r, /^user-install: io: can't move (the previous )?bin\/sagebrush-agent/);
  } finally { chmodSync(join(f.prefix, "bin"), 0o755); }
  assert.equal(nodeVersion(f.prefix), "v0.0.0-fixture", "the previous Node");
  assert.ok(existsSync(join(f.prefix, "sagebrush-agent", "PREVIOUS")), "the previous agent");
  assert.deepEqual(leftovers(f.prefix), []);
});

test("review 5: an installed Node that doesn't run from its place is never left installed; the previous install is back", { skip: !linux }, () => {
  const f = fixtures();
  assert.equal(run(args(f)).status, 0);
  writeFileSync(join(f.prefix, "sagebrush-agent", "PREVIOUS"), "x");
  const g = fixtures(version("v1.0.0-fixture"));
  const r = run(args(g, { prefix: f.prefix }), { env: { SB_USER_INSTALL_TEST_FAIL_PLACE: "node-run" } });
  refused(r, /^user-install: node_broken: the installed Node doesn't run; the previous install is back/);
  assert.equal(nodeVersion(f.prefix), "v0.0.0-fixture");
  assert.ok(existsSync(join(f.prefix, "sagebrush-agent", "PREVIOUS")));
  assert.deepEqual(leftovers(f.prefix), []);
});

test("review 2, 3: a directory where the launcher or the engine goes is refused, never filled", { skip: !linux }, () => {
  const f = fixtures();
  mkdirSync(join(f.prefix, "bin", "sagebrush-agent"), { recursive: true });
  refused(run(args(f)), /^user-install: io: .*bin\/sagebrush-agent is there and not a file/);
  assert.ok(!existsSync(join(f.prefix, "node")), "nothing installed");
  const g = fixtures({ bundleEdit: (p) => mkdirSync(join(p, "bin", "sagebrush-agent-backup")) });
  refused(run(args(g)), /^user-install: not_a_bundle: the bundle already holds bin\/sagebrush-agent-backup/);
});

test("review 4: the bundle's pin read as the host reads it: one line, the right name, at most one newline", { skip: !linux }, () => {
  for (const [why, body] of [["another name", (s) => `${s}  other-name\n`], ["two newlines", (s) => `${s}  sagebrush-agent-backup\n\n`], ["one space", (s) => `${s} sagebrush-agent-backup\n`], ["upper case", (s) => `${s.toUpperCase()}  sagebrush-agent-backup\n`]]) {
    const f = fixtures();
    const g = fixtures({ bundleEdit: (p) => writeFileSync(join(p, "lib/fleet/host/backup.sha256"), body(sha(f.engine))) });
    refused(run(args(g, { engine: f.engine, engineSha: sha(f.engine) })), /^user-install: engine_pin: /, why);
  }
  // (and the host's own form, with or without its one newline, installs)
  for (const nl of ["\n", ""]) {
    const f = fixtures();
    const g = fixtures({ bundleEdit: (p) => writeFileSync(join(p, "lib/fleet/host/backup.sha256"), `${sha(f.engine)}  sagebrush-agent-backup${nl}`) });
    assert.equal(run(args(g, { engine: f.engine, engineSha: sha(f.engine) })).status, 0, JSON.stringify(nl));
  }
});

test("review 7: a prefix spelled with a repeated slash installs, at the one spelling", { skip: !linux }, () => {
  const f = fixtures();
  const r = run(args(f, { prefix: f.prefix.replace("/opt/", "//opt//") + "/" }));
  assert.equal(r.status, 0, r.stderr);
  assert.match(readFileSync(join(f.prefix, "bin/sagebrush-agent"), "utf8"), new RegExp(`exec "${f.prefix}/node/bin/node"`));
});

test("review 9, 10, 11: one stderr line and nothing staged left, for a read-only directory in a refused bundle, a garbage tarball, and a newline in an argument", { skip: !linux || process.getuid() === 0 }, () => {
  const f = fixtures({ pin: "f".repeat(64), bundleEdit: (p) => { mkdirSync(join(p, "ro")); writeFileSync(join(p, "ro", "x"), "x"); chmodSync(join(p, "ro"), 0o555); } });
  refused(run(args(f)), /^user-install: engine_pin: /);
  assert.deepEqual(leftovers(f.prefix), []);
  const g = fixtures();
  const junk = join(g.root, "junk.tgz");
  writeFileSync(junk, randomBytes(2048));
  refused(run(args(g, { bundle: junk, bundleSha: sha(junk) })), /^user-install: extract_failed: agent bundle: /);
  assert.deepEqual(leftovers(g.prefix), []);
  refused(run(["--bogus\nsecond line"]), /^user-install: usage: unknown argument: --bogus second line$/m);
});

test("review 2 (at 05a03e9), 4: TAR_OPTIONS can't drop a member of a checked archive", { skip: !linux }, () => {
  const f = fixtures();
  const r = run(args(f), { env: { TAR_OPTIONS: "--exclude=index.js" } });
  assert.equal(r.status, 0, r.stderr);
  assert.ok(existsSync(join(f.prefix, "sagebrush-agent/node_modules/dep/index.js")), "the excluded member is installed");
});

test("review 2 (at 05a03e9), 6: a link hidden in an unreadable directory, and a name with a newline, are refused in one line", { skip: !linux || process.getuid() === 0 }, () => {
  // (the directory mode 000 in the archive: its entry appended with --mode, then the link inside it)
  const f = fixtures({ bundleEdit: (p) => { mkdirSync(join(p, "shut")); symlinkSync("../../../../etc/passwd", join(p, "shut", "evil")); } });
  const t = join(f.root, "shut.tar"), src = join(f.root, "src");
  tar(["-cf", t, "--exclude=package/shut", "package"], src);
  tar(["-rf", t, "--mode=000", "--no-recursion", "package/shut"], src);
  tar(["-rf", t, "package/shut/evil"], src);
  writeFileSync(f.bundle, gzipSync(readFileSync(t)));
  refused(run(args(f)), /^user-install: unsafe_member: agent bundle: a link out of the tree: shut\/evil/);
  assert.ok(!existsSync(join(f.prefix, "sagebrush-agent")));
  assert.deepEqual(leftovers(f.prefix), []);
  const g = fixtures({ bundleEdit: (p) => symlinkSync("../dep/index.js", join(p, "node_modules/.bin/two\nlines")) });
  refused(run(args(g)), /^user-install: unsafe_member: agent bundle: a name with a newline: /);
  assert.deepEqual(leftovers(g.prefix), []);
  // (and // is the root, refused as / is)
  refused(run(args(g, { prefix: "//" })), /^user-install: usage: --prefix must not be \//);
});

test("review 3 (at 422b0b8), 2: a second install into a prefix while one runs is refused, never overlapped", { skip: !linux }, () => {
  const f = fixtures();
  mkdirSync(f.prefix);
  // (the lock held by another process for the whole run)
  const r = spawnSync("flock", [join(f.prefix, ".user-install.lock"), "sh", SCRIPT, ...args(f)], { encoding: "utf8" });
  refused(r, /^user-install: io: another install into .* is running$/m);
  assert.ok(!existsSync(join(f.prefix, "sagebrush-agent")));
  assert.deepEqual(leftovers(f.prefix), []);
  // (and once it's free, the install goes ahead)
  assert.equal(run(args(f)).status, 0);
});

test("review 3 (at 422b0b8), backlog: a pin with a NUL is refused, as the host refuses it", { skip: !linux }, () => {
  const f = fixtures({ bundleEdit: (p) => { const q = join(p, "lib/fleet/host/backup.sha256"); writeFileSync(q, readFileSync(q, "utf8").replace("\n", "\0")); } });
  refused(run(args(f)), /^user-install: engine_pin: .*NUL/);
});

test("review 4 (at 7bd431f), 5: a TERM right after any part moves aside or moves in puts the whole previous install back", { skip: !linux }, () => {
  for (const at of ["node-aside", "node-in", "sagebrush-agent-aside", "sagebrush-agent-in", "bin/sagebrush-agent-aside", "bin/sagebrush-agent-in"]) {
    const f = fixtures({ bundleEdit: (p) => writeFileSync(join(p, "bin", "sagebrush-agent.mjs"), "// old\n") });
    assert.equal(run(args(f)).status, 0);
    const before = { agent: readFileSync(join(f.prefix, "sagebrush-agent/bin/sagebrush-agent.mjs"), "utf8"), launcher: readFileSync(join(f.prefix, "bin/sagebrush-agent"), "utf8") };
    const g = fixtures({ bundleEdit: (p) => writeFileSync(join(p, "bin", "sagebrush-agent.mjs"), "// new\n") });
    const r = run(args(g, { prefix: f.prefix }), { env: { SB_USER_INSTALL_TEST_TERM_AT: at } });
    assert.notEqual(r.status, 0, at);
    assert.equal(readFileSync(join(f.prefix, "sagebrush-agent/bin/sagebrush-agent.mjs"), "utf8"), before.agent, at);
    assert.equal(readFileSync(join(f.prefix, "bin/sagebrush-agent"), "utf8"), before.launcher, at);
    assert.ok(existsSync(join(f.prefix, "node/bin/node")), at);
    assert.deepEqual(leftovers(f.prefix), [], at);
  }
});

test("review 4 (at 7bd431f), backlog: a prefix under a setgid directory installs (its directories inherit the bit; files never do)", { skip: !linux }, () => {
  const f = fixtures();
  chmodSync(join(f.root, "opt"), 0o2755);
  const r = run(args(f));
  assert.equal(r.status, 0, r.stderr);
});

const sudoOk = linux && process.env.SB_TEST_SUDO === "1" && spawnSync("sudo", ["-n", "true"]).status === 0;
test("S1/B4 as root: inputs and the prefix's parent must be root-only; installed root-owned", { skip: !sudoOk && "SB_TEST_SUDO=1 with passwordless sudo" }, () => {
  const f = fixtures();
  // (the fixtures, as the user made them, are not root-owned: refused)
  refused(run(args(f), { sudo: true }), /^user-install: untrusted_path: .*not root-only/);
  // (root-owned copies under a root-only directory)
  // (directly under /: a runner's /opt need not be root-only)
  const safe = "/sb-user-install-test-" + process.pid;
  const sh = (cmd) => { const r = spawnSync("sudo", ["-n", "/bin/sh", "-c", cmd], { encoding: "utf8" }); assert.equal(r.status, 0, r.stderr); };
  sh(`mkdir -m 0755 ${safe} ${safe}/in && cp ${f.node} ${f.bundle} ${f.engine} ${safe}/in/ && chmod 0644 ${safe}/in/*`);
  try {
    const g = { node: `${safe}/in/node-v0-linux-x64.tar.gz`, bundle: `${safe}/in/bundle.tgz`, engine: `${safe}/in/engine`, prefix: `${safe}/sb` };
    const shas = { nodeSha: sha(f.node), bundleSha: sha(f.bundle), engineSha: sha(f.engine) };
    const r = run(args(f, { ...g, ...shas }), { sudo: true });
    assert.equal(r.status, 0, r.stderr);
    for (const p of ["sb", "sb/node/bin/node", "sb/sagebrush-agent/bin/sagebrush-agent-backup", "sb/bin/sagebrush-agent"]) {
      const st = lstatSync(join(safe, p));
      assert.equal(st.uid, 0, p);
      assert.equal(st.mode & 0o022, 0, p);
    }
    // (a group-writable parent of the prefix: refused)
    sh(`mkdir -m 0775 ${safe}/gw`);
    refused(run(args(f, { ...g, ...shas, prefix: `${safe}/gw/sb` }), { sudo: true }), /prefix's parent is not root-only/);
    // (an input under a world-writable directory: refused)
    refused(run(args(f, { ...g, ...shas, engine: f.engine }), { sudo: true }), /not root-only/);
  } finally { sh(`rm -rf -- ${safe}`); }
});
