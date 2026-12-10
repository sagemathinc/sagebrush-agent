// Install on first use (lib/tool-fetch.mjs, the coordinator's GO, the security review's J1-J6): one path for every
// pinned vendor program; here Claude Code through it (lib/claude-cli.mjs ensureClaude, cachedClaude). A stand-in for
// fetch serves made-up archives; no network.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { cachedClaude, CLAUDE_PINNED, claudeBinary, claudeCacheDir, ensureClaude } from "../lib/claude-cli.mjs";
import { FETCH } from "../lib/codex-fetch.mjs";
import { ensurePinned, execProbe, lookupDirs, mountOf, ownPrivateGroup, privateCache, toolCacheRoot, ToolFetchError } from "../lib/tool-fetch.mjs";
import { PLATFORMS } from "../scripts/tool-pin.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const sha = (b) => createHash("sha256").update(b).digest("hex");
function header(name, size, { type = "0", mode = 0o644 } = {}) {
  const h = Buffer.alloc(512);
  h.write(name, 0, 100);
  h.write(mode.toString(8).padStart(7, "0") + "\0", 100);
  h.write("0000000\0", 108);
  h.write("0000000\0", 116);
  h.write(size.toString(8).padStart(11, "0") + "\0", 124);
  h.write("00000000000\0", 136);
  h.write(type, 156);
  h.write("ustar\0", 257);
  h.write("00", 263);
  h.write("        ", 148);
  let sum = 0;
  for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  return h;
}
const pad = (n) => Buffer.alloc((512 - (n % 512)) % 512);
const member = (name, data, opts) => Buffer.concat([header(name, data.length, opts), data, pad(data.length)]);
const CLAUDE = Buffer.from("#!/bin/sh\necho '2.1.330 (Claude Code)'\n"), PKG = Buffer.from('{"name":"@anthropic-ai/claude-agent-sdk-linux-x64"}');
const ARCHIVE = gzipSync(Buffer.concat([member("package/claude", CLAUDE, { mode: 0o755 }), member("package/package.json", PKG), Buffer.alloc(1024)]));
const URL0 = "https://registry.npmjs.org/@anthropic-ai/claude-agent-sdk-linux-x64/-/claude-agent-sdk-linux-x64-0.3.330.tgz";
const ENTRY = { url: URL0, size: ARCHIVE.length, sha256: sha(ARCHIVE), bin: "claude", files: { claude: { size: CLAUDE.length, sha256: sha(CLAUDE), exec: true }, "package.json": { size: PKG.length, sha256: sha(PKG) } } };
const PIN = { claudeCodeVersion: "2.1.330", sdkVersion: "0.3.330", platforms: { "linux-x64": ENTRY } };
function server(routes) {
  const f = async (url, init) => { f.calls.push({ url, init }); const r = routes[url]; return r === undefined ? new Response("no", { status: 404 }) : new Response(r, { status: 200 }); };
  f.calls = [];
  return f;
}
const linux = process.platform === "linux";
const scratchEnv = () => ({ XDG_CACHE_HOME: tmpDir("sb-tool-cache-") });

test("the Claude pin: the Claude Code release from the SDK release package.json depends on, every platform from npm only, one executable claude per platform", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(CLAUDE_PINNED.sdkVersion, pkg.dependencies["@anthropic-ai/claude-agent-sdk"], "the pin follows the SDK the agent depends on");
  assert.match(CLAUDE_PINNED.claudeCodeVersion, /^\d+\.\d+\.\d+$/, "a release, whichever the weekly bump has pinned");
  assert.deepEqual(Object.keys(CLAUDE_PINNED.platforms).sort(), [...PLATFORMS].sort());
  for (const [p, e] of Object.entries(CLAUDE_PINNED.platforms)) {
    assert.equal(e.url, `https://registry.npmjs.org/@anthropic-ai/claude-agent-sdk-${p}/-/claude-agent-sdk-${p}-${CLAUDE_PINNED.sdkVersion}.tgz`, p);
    assert.match(e.sha256, /^[0-9a-f]{64}$/, p);
    assert.match(e.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/, p);
    const bin = p.startsWith("win32-") ? "claude.exe" : "claude";
    assert.equal(e.bin, bin, p);
    assert.equal(e.files[bin].sha256, e.binSha256, p);
    if (!p.startsWith("win32-")) assert.equal(e.files[bin].exec, true, p);
  }
});

test("first use: fetched from the pinned URL with no credentials sent, unpacked, checked, then used from the cache; progress reported", { skip: !linux }, async () => {
  const env = scratchEnv();
  const f = server({ [URL0]: ARCHIVE });
  const seen = [];
  const bin = await ensureClaude({ env, pin: PIN, platform: "linux-x64", fetchFn: f, binary: () => null, limits: { ...FETCH, progressEvery: 1 }, onProgress: (got, size) => seen.push([got, size]) });
  assert.equal(bin, join(toolCacheRoot("claude", env), "0.3.330-linux-x64", "claude"));
  assert.deepEqual(readFileSync(bin), CLAUDE);
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].url, URL0);
  assert.equal(new Headers(f.calls[0].init?.headers).get("authorization"), null, "J4: no Authorization header");
  assert.ok(seen.length >= 1 && seen.at(-1)[0] === ARCHIVE.length, "progress up to the whole archive");
  // (and then from the cache: nothing fetched; claudeBinary finds it when node_modules has none)
  assert.equal(await ensureClaude({ env, pin: PIN, platform: "linux-x64", fetchFn: f, binary: () => null }), bin);
  assert.equal(f.calls.length, 1);
  assert.equal(cachedClaude({ env, pin: PIN, platform: "linux-x64" }), bin);
  assert.equal(claudeBinary({ resolve: () => { throw new Error("none"); }, cached: () => cachedClaude({ env, pin: PIN, platform: "linux-x64" }) }), bin);
  assert.equal(claudeCacheDir({ env, pin: PIN, platform: "linux-x64" }), join(toolCacheRoot("claude", env), "0.3.330-linux-x64"));
});

test("J3: a cached copy that no longer matches is never used: claudeBinary doesn't return it, and the next ensure moves it aside and fetches again", { skip: !linux }, async () => {
  const env = scratchEnv();
  const f = server({ [URL0]: ARCHIVE });
  const bin = await ensureClaude({ env, pin: PIN, platform: "linux-x64", fetchFn: f, binary: () => null });
  chmodSync(bin, 0o755);
  writeFileSync(bin, "#!/bin/sh\necho tampered\n");
  assert.equal(cachedClaude({ env, pin: PIN, platform: "linux-x64" }), null, "not run unverified");
  assert.equal(await ensureClaude({ env, pin: PIN, platform: "linux-x64", fetchFn: f, binary: () => null }), bin);
  assert.deepEqual(readFileSync(bin), CLAUDE);
  assert.equal(f.calls.length, 2);
  const root = toolCacheRoot("claude", env);
  assert.equal(readdirSync(root).filter((n) => n.startsWith("0.3.330-linux-x64.bad-")).length, 1, "the bad copy moved aside, not deleted");
});

test("J2: two turns at once fetch once; both get the same checked copy", { skip: !linux }, async () => {
  const env = scratchEnv();
  const f = server({ [URL0]: ARCHIVE });
  const [a, b] = await Promise.all([1, 2].map(() => ensureClaude({ env, pin: PIN, platform: "linux-x64", fetchFn: f, binary: () => null })));
  assert.equal(a, b);
  assert.equal(f.calls.length, 1);
});

test("J5: closed codes: no pin for this platform, other bytes than pinned, a host other than npm's; nothing is left in place", { skip: !linux }, async () => {
  const env = scratchEnv();
  await assert.rejects(ensureClaude({ env, pin: PIN, platform: "freebsd-x64", fetchFn: server({}), binary: () => null }), (e) => e.code === "claude_platform");
  const other = gzipSync(Buffer.from("not the archive"));
  await assert.rejects(ensureClaude({ env, pin: { ...PIN, platforms: { "linux-x64": { ...ENTRY, size: other.length } } }, platform: "linux-x64", fetchFn: server({ [URL0]: other }), binary: () => null }),
    (e) => e instanceof ToolFetchError && e.code === "claude_archive" && !/Codex/.test(e.message));
  await assert.rejects(ensureClaude({ env, pin: { ...PIN, platforms: { "linux-x64": { ...ENTRY, url: "https://example.org/claude.tgz" } } }, platform: "linux-x64", fetchFn: server({}), binary: () => null }),
    (e) => e instanceof ToolFetchError && e.code.startsWith("claude_") && /registry\.npmjs\.org/.test(e.message));
  const root = toolCacheRoot("claude", env);
  assert.ok(!existsSync(join(root, "0.3.330-linux-x64")), "nothing installed");
  assert.deepEqual(readdirSync(root).filter((n) => n.startsWith(".fetch-")), [], "no temp left");
});

test("ensurePinned: a cache directory open to others is refused with the caller's code and class; nothing fetched", { skip: !linux }, async () => {
  const env = scratchEnv();
  const root = toolCacheRoot("demo", env);
  await ensurePinned({ root, name: "x", entry: ENTRY, what: "Demo", prefix: "demo", fetchFn: server({ [URL0]: ARCHIVE }) });
  chmodSync(root, 0o755);
  class DemoError extends Error { constructor(code, m) { super(m); this.code = code; } }
  const f = server({ [URL0]: ARCHIVE });
  await assert.rejects(ensurePinned({ root, name: "y", entry: ENTRY, what: "Demo", prefix: "demo", Fail: DemoError, fetchFn: f }), (e) => e instanceof DemoError && e.code === "demo_cache" && /Demo cache directory/.test(e.message));
  assert.equal(f.calls.length, 0);
});

test("security review C1: a verified copy in a cache whose own directories aren't private is never returned; the next ensure says claude_cache", { skip: !linux }, async () => {
  const env = scratchEnv();
  const bin = await ensureClaude({ env, pin: PIN, platform: "linux-x64", fetchFn: server({ [URL0]: ARCHIVE }), binary: () => null });
  assert.equal(cachedClaude({ env, pin: PIN, platform: "linux-x64" }), bin, "private: returned");
  const root = toolCacheRoot("claude", env);
  for (const d of [root, join(root, "..")]) {
    chmodSync(d, 0o777);
    assert.equal(cachedClaude({ env, pin: PIN, platform: "linux-x64" }), null, `${d} open to others`);
    await assert.rejects(ensureClaude({ env, pin: PIN, platform: "linux-x64", fetchFn: server({}), binary: () => cachedClaude({ env, pin: PIN, platform: "linux-x64" }) }), (e) => e.code === "claude_cache");
    chmodSync(d, 0o700);
  }
  // (nothing cached: null, and nothing is made)
  const empty = scratchEnv();
  assert.equal(cachedClaude({ env: empty, pin: PIN, platform: "linux-x64" }), null);
  assert.ok(!existsSync(toolCacheRoot("claude", empty)), "no cache directory made by a lookup");
});

test("review (final round at 28982cd): a fresh account with no cache folder installs; a cache base others can write is refused claude_cache", { skip: !linux }, async () => {
  const fresh = { XDG_CACHE_HOME: join(tmpDir("sb-tool-fresh-"), "no", "such", "cache") };
  const bin = await ensureClaude({ env: fresh, pin: PIN, platform: "linux-x64", fetchFn: server({ [URL0]: ARCHIVE }), binary: () => null, musl: false });
  assert.deepEqual(readFileSync(bin), CLAUDE);
  const env = scratchEnv();
  // (group-writable: refused unless the group is the account's own private group; world-writable: refused)
  chmodSync(env.XDG_CACHE_HOME, 0o775);
  const root = toolCacheRoot("claude", env);
  assert.throws(() => privateCache(root, { what: "Claude Code", prefix: "claude", privateGroup: () => false }), (e) => e.code === "claude_cache" && /others can change/.test(e.message));
  privateCache(root, { what: "Claude Code", prefix: "claude", privateGroup: () => true });
  chmodSync(env.XDG_CACHE_HOME, 0o777);
  assert.throws(() => privateCache(root, { what: "Claude Code", prefix: "claude", privateGroup: () => true }), (e) => e.code === "claude_cache");
  // (sticky, as /tmp: others can't rename what's ours in it, so it's fine)
  chmodSync(env.XDG_CACHE_HOME, 0o1777);
  assert.ok(await ensureClaude({ env, pin: PIN, platform: "linux-x64", fetchFn: server({ [URL0]: ARCHIVE }), binary: () => null, musl: false }));
});

test("review (final round at 28982cd): a stopped waiter leaves a shared download at once; the others still get it; the download stops only when no one waits", { skip: !linux }, async () => {
  const env = scratchEnv();
  let release;
  const gate = new Promise((r) => { release = r; });
  let aborted = false;
  const f = async (url, init) => { init?.signal?.addEventListener("abort", () => { aborted = true; }); await gate; return new Response(ARCHIVE, { status: 200 }); };
  const a = new AbortController(), b = new AbortController();
  const pa = ensureClaude({ env, pin: PIN, platform: "linux-x64", fetchFn: f, binary: () => null, signal: a.signal, musl: false });
  const pb = ensureClaude({ env, pin: PIN, platform: "linux-x64", fetchFn: f, binary: () => null, signal: b.signal, musl: false });
  a.abort();
  await assert.rejects(pa, (e) => e.name === "AbortError", "the stopped one leaves at once");
  assert.equal(aborted, false, "the download goes on for the other");
  release();
  assert.ok((await pb).endsWith("/claude"));
  // (everyone stopped: the download is cancelled)
  const env2 = scratchEnv();
  let aborted2 = false;
  const f2 = async (url, init) => new Promise((_, reject) => { init?.signal?.addEventListener("abort", () => { aborted2 = true; reject(Object.assign(new Error("aborted"), { name: "AbortError" })); }); });
  const c = new AbortController();
  const pc = ensureClaude({ env: env2, pin: PIN, platform: "linux-x64", fetchFn: f2, binary: () => null, signal: c.signal, musl: false });
  c.abort();
  await assert.rejects(pc);
  await new Promise((r) => setImmediate(r));
  assert.equal(aborted2, true);
});

test("review (final round at 28982cd): Linux without glibc gets claude_platform, never the glibc build; the proposal is never written over the pin, by a hard link either", { skip: !linux }, async () => {
  await assert.rejects(ensureClaude({ env: scratchEnv(), pin: PIN, platform: "linux-x64", fetchFn: server({}), binary: () => null, musl: true }), (e) => e.code === "claude_platform" && /musl/.test(e.message));
  const { checkOut: toolCheckOut } = await import("../scripts/tool-pin.mjs");
  const checkOut = (out, pinFile) => toolCheckOut("claude", out, pinFile);
  const { linkSync } = await import("node:fs");
  const dir = tmpDir("sb-pin-link-");
  const pinFile = join(dir, "claude-pin.json"), link = join(dir, "proposal.json");
  writeFileSync(pinFile, "{}");
  linkSync(pinFile, link);
  assert.throws(() => checkOut(link, pinFile), /can't be written over lib\/claude-pin.json/);
  assert.equal(checkOut(join(dir, "other.json"), pinFile), join(dir, "other.json"));
});

test("tests review on #340: a fresh account with a login umask of 0002 installs (the base is made 0700); its own private group, read from passwd and group files, is told from a shared one", { skip: !linux }, async () => {
  const old = process.umask(0o002);
  try {
    const fresh = { XDG_CACHE_HOME: join(tmpDir("sb-tool-umask-"), "no", "cache") };
    const bin = await ensureClaude({ env: fresh, pin: PIN, platform: "linux-x64", fetchFn: server({ [URL0]: ARCHIVE }), binary: () => null, musl: false });
    assert.deepEqual(readFileSync(bin), CLAUDE);
    const { statSync } = await import("node:fs");
    assert.equal(statSync(fresh.XDG_CACHE_HOME).mode & 0o777, 0o700, "the base it made is 0700, whatever the umask");
  } finally { process.umask(old); }
  const gid = process.getgid(), uid = process.getuid();
  const files = (passwd, group) => (f) => (f === "/etc/passwd" ? passwd : group);
  assert.equal(ownPrivateGroup(gid, { uid, user: "me", read: files(`me:x:${uid}:${gid}::/h:/bin/sh\n`, `me:x:${gid}:\n`) }), true);
  assert.equal(ownPrivateGroup(gid, { uid, user: "me", read: files(`me:x:${uid}:${gid}::/h:/bin/sh\nyou:x:${uid + 1}:${gid}::/h2:/bin/sh\n`, `me:x:${gid}:\n`) }), false, "another account's primary group too");
  assert.equal(ownPrivateGroup(gid, { uid, user: "me", read: files(`me:x:${uid}:${gid}::/h:/bin/sh\n`, `staff:x:${gid}:you\n`) }), false, "another member listed");
  assert.equal(ownPrivateGroup(gid + 1, { uid, user: "me", read: files("", "") }), false, "not this account's group");
  assert.equal(ownPrivateGroup(gid, { uid, user: "me", read: () => { throw new Error("EACCES"); } }), false, "unreadable: no");
  // (security review C2: a shared group such as "users", no members listed and no other local account (accounts from
  //  LDAP or SSSD), is not this account's private group; nor is a group the local file doesn't have at all)
  assert.equal(ownPrivateGroup(gid, { uid, user: "me", read: files(`me:x:${uid}:${gid}::/h:/bin/sh\n`, `users:x:${gid}:\n`) }), false, "a group named otherwise");
  assert.equal(ownPrivateGroup(gid, { uid, user: "me", read: files(`me:x:${uid}:${gid}::/h:/bin/sh\n`, "") }), false, "not in the group file");
});

test("automated review at 915dc80: a cache under a folder others can write (anywhere above it, not sticky) is refused; a warm cache on musl is never used; the proposal never clobbers a file at a temp name", { skip: !linux }, async () => {
  const { mkdirSync, statSync } = await import("node:fs");
  const open = tmpDir("sb-tool-anc-");
  chmodSync(open, 0o777); // (world-writable, not sticky: anyone could rename what's in it)
  const env = { XDG_CACHE_HOME: join(open, "cache") };
  mkdirSync(env.XDG_CACHE_HOME, { mode: 0o700 });
  assert.throws(() => privateCache(toolCacheRoot("claude", env), { what: "Claude Code", prefix: "claude" }), (e) => e.code === "claude_cache" && e.message.includes(open));
  chmodSync(open, 0o1777); // (sticky, as /tmp: fine)
  privateCache(toolCacheRoot("claude", env), { what: "Claude Code", prefix: "claude" });
  // (a warm cache: returned on glibc, never on musl)
  const warm = scratchEnv();
  const bin = await ensureClaude({ env: warm, pin: PIN, platform: "linux-x64", fetchFn: server({ [URL0]: ARCHIVE }), binary: () => null, musl: false });
  assert.equal(cachedClaude({ env: warm, pin: PIN, platform: "linux-x64", musl: false }), bin);
  assert.equal(cachedClaude({ env: warm, pin: PIN, platform: "linux-x64", musl: true }), null);
  // (the proposal: a file already at a .tmp sibling is left as it was)
  const { writeProposal } = await import("../scripts/tool-pin.mjs");
  const dir = tmpDir("sb-pin-tmp-");
  const target = join(dir, "proposal.json");
  writeFileSync(`${target}.tmp`, "mine");
  writeProposal(target, { proposal: true });
  assert.equal(readFileSync(`${target}.tmp`, "utf8"), "mine");
  assert.deepEqual(JSON.parse(readFileSync(target, "utf8")), { proposal: true });
  assert.deepEqual(readdirSync(dir).sort(), ["proposal.json", "proposal.json.tmp"], "no temp left behind");
  void statSync;
});

test("automated review at 6cfb5c4: a cache base that is a link to a private folder beneath one others can write is refused; a link to a safe place is fine", { skip: !linux }, async () => {
  const { mkdirSync, symlinkSync } = await import("node:fs");
  const open = tmpDir("sb-tool-lnk-");
  chmodSync(open, 0o777); // (world-writable, not sticky)
  mkdirSync(join(open, "real"), { mode: 0o700 });
  const safe = tmpDir("sb-tool-lnk-safe-");
  chmodSync(safe, 0o700);
  symlinkSync(join(open, "real"), join(safe, "cache"));
  const env = { XDG_CACHE_HOME: join(safe, "cache") };
  assert.throws(() => privateCache(toolCacheRoot("claude", env), { what: "Claude Code", prefix: "claude" }), (e) => e.code === "claude_cache" && e.message.includes(open));
  chmodSync(open, 0o1777); // (sticky: fine, through the link too)
  privateCache(toolCacheRoot("claude", env), { what: "Claude Code", prefix: "claude" });
});

test("automated review at 82cc1a4: a link on the way through a folder others can write (on neither the written nor the real path's ancestors) is refused; on Windows the base's access list is read too", { skip: !linux }, async () => {
  const { mkdirSync, symlinkSync } = await import("node:fs");
  const safe = tmpDir("sb-tool-hop-safe-");
  chmodSync(safe, 0o700);
  mkdirSync(join(safe, "real"), { mode: 0o700 });
  const open = tmpDir("sb-tool-hop-open-");
  chmodSync(open, 0o777); // (world-writable, not sticky: anyone could replace the link in it)
  symlinkSync(join(safe, "real"), join(open, "hop"));
  symlinkSync(join(open, "hop"), join(safe, "cache"));
  const env = { XDG_CACHE_HOME: join(safe, "cache") };
  assert.throws(() => privateCache(toolCacheRoot("claude", env), { what: "Claude Code", prefix: "claude" }), (e) => e.code === "claude_cache" && e.message.includes(open));
  chmodSync(open, 0o1777); // (sticky: fine)
  privateCache(toolCacheRoot("claude", env), { what: "Claude Code", prefix: "claude" });
  // (lookupDirs: every folder passed through, the link's own folder and its target's included; a loop is refused)
  const dirs = lookupDirs(join(safe, "cache"));
  for (const d of [safe, open, join(safe, "real")]) assert.ok(dirs.includes(d), d);
  symlinkSync(join(safe, "loop2"), join(safe, "loop1"));
  symlinkSync(join(safe, "loop1"), join(safe, "loop2"));
  assert.throws(() => lookupDirs(join(safe, "loop1")), (e) => e.code === "ELOOP");
  // (Windows: the base, then the cache's two folders, in one access-list read)
  const seen = [];
  privateCache(toolCacheRoot("claude", env), { what: "Claude Code", prefix: "claude", platform: "win32", acl: (d) => { seen.push(d); return null; } });
  assert.deepEqual(seen, [[join(safe, "cache"), join(safe, "cache", "sagebrush-agent"), join(safe, "cache", "sagebrush-agent", "claude")]]);
});

// ---- a cache on a filesystem mounted noexec: refused at install, with a code that names the mount, not a pinned program
//  that later "exits without starting" (the weekly real-turn smoke, Dec 8 2026: a container's tmpfs HOME)
const MOUNTINFO = [
  "22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw",
  "40 22 0:35 / /tmp/home rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,mode=700",
  "41 22 0:36 / /tmp/home\\040x rw,relatime - tmpfs tmpfs rw",
].join("\n");

test("mountOf: the longest mount point containing the path, its options; an octal escape read", () => {
  assert.deepEqual(mountOf("/tmp/home/.cache/sagebrush-agent/codex", () => MOUNTINFO), { point: "/tmp/home", options: "rw,nosuid,nodev,noexec,relatime" });
  assert.deepEqual(mountOf("/tmp/home x/y", () => MOUNTINFO), { point: "/tmp/home x", options: "rw,relatime" });
  assert.equal(mountOf("/usr/bin", () => MOUNTINFO).point, "/");
  assert.equal(mountOf("/x", () => { throw new Error("no proc"); }), null);
});

test("execProbe: a refused run (EACCES or EPERM) is <prefix>_cache_noexec, naming the mount and SB_TOOL_CACHE; anything else passes", { skip: process.platform === "win32" }, () => {
  const root = tmpDir("sb-exec-probe-");
  for (const code of ["EACCES", "EPERM"]) {
    let e = null;
    try { execProbe(root, { what: "Codex", prefix: "codex", run: () => ({ error: { code } }), mountinfo: () => MOUNTINFO.replace("/tmp/home ", `${root} `) }); } catch (x) { e = x; }
    assert.ok(e instanceof ToolFetchError && e.code === "codex_cache_noexec", code);
    assert.match(e.message, /is mounted noexec/);
    assert.match(e.message, /SB_TOOL_CACHE/);
  }
  assert.doesNotThrow(() => execProbe(root, { what: "Codex", prefix: "codex", run: () => ({ status: 0 }) }));
  assert.doesNotThrow(() => execProbe(root, { what: "Codex", prefix: "codex", run: () => ({ error: { code: "ENOENT" } }) }), "no /bin/sh: not this");
  assert.deepEqual(readdirSync(root), [], "the probe leaves nothing behind");
});

test("execProbe: a umask of 0177 doesn't make a filesystem that runs programs look noexec (the probe's mode is set, not masked)", { skip: process.platform === "win32" }, (t) => {
  const root = tmpDir("sb-exec-umask-");
  try { execProbe(root, { what: "Codex", prefix: "codex" }); } catch { t.skip("this machine's temporary folder doesn't run programs"); return; }
  const old = process.umask(0o177);
  try {
    assert.doesNotThrow(() => execProbe(root, { what: "Codex", prefix: "codex" }));
  } finally { process.umask(old); }
  assert.deepEqual(readdirSync(root), [], "the probe leaves nothing behind");
});

test("toolCacheRoot: an absolute SB_TOOL_CACHE replaces the base; a relative one is ignored", { skip: process.platform === "win32" }, () => {
  assert.equal(toolCacheRoot("codex", { SB_TOOL_CACHE: "/var/cache/sb", XDG_CACHE_HOME: "/x" }, "linux", "/home/u"), "/var/cache/sb/sagebrush-agent/codex");
  assert.equal(toolCacheRoot("codex", { SB_TOOL_CACHE: "rel/dir" }, "linux", "/home/u"), "/home/u/.cache/sagebrush-agent/codex");
  assert.equal(toolCacheRoot("codex", { SB_TOOL_CACHE: "/var/cache/sb" }, "darwin", "/Users/u"), "/var/cache/sb/sagebrush-agent/codex");
});

test("toolCacheRoot: an existing SB_TOOL_CACHE is taken as the kernel resolves it, a symlink before .. included", { skip: process.platform === "win32" }, () => {
  // (t/link -> t/b/x: "t/link/../c" is t/b/c to the kernel, t/c by name)
  const t = realpathSync(tmpDir("sb-tool-cache-real-"));
  for (const d of ["b/x", "b/c", "c"]) mkdirSync(join(t, d), { recursive: true });
  symlinkSync(join(t, "b", "x"), join(t, "link"));
  assert.equal(toolCacheRoot("opencode", { SB_TOOL_CACHE: `${t}/link/../c` }, "linux", "/home/u"), join(t, "b", "c", "sagebrush-agent", "opencode"));
});

// (a real noexec mount this account can write, when the machine has one, e.g. /dev/shm in a container: the install is
//  refused with the clear code, and nothing is fetched)
const noexecDir = (() => {
  if (!linux) return null;
  try {
    for (const line of readFileSync("/proc/self/mountinfo", "utf8").split("\n")) {
      const f = line.split(" ");
      if (f.length < 6 || !/(^|,)noexec(,|$)/.test(f[5]) || !/^\/(dev\/shm|tmp|run\/user\/\d+)(\/|$)/.test(f[4])) continue;
      const d = join(f[4], `sb-noexec-${process.pid}`);
      try { mkdirSync(d, { mode: 0o700 }); return d; } catch { /* (not writable) */ }
    }
  } catch { /* (no proc) */ }
  return null;
})();
test("ensurePinned on a real noexec mount: <prefix>_cache_noexec, and nothing fetched", { skip: noexecDir ? false : "no writable noexec mount on this machine" }, async () => {
  let fetched = 0;
  const root = toolCacheRoot("demo", { SB_TOOL_CACHE: noexecDir });
  try {
    await assert.rejects(ensurePinned({ root, name: "x", entry: ENTRY, what: "Demo", prefix: "demo", fetchFn: async (...a) => { fetched++; return server({ [URL0]: ARCHIVE })(...a); } }),
      (e) => e.code === "demo_cache_noexec" && /noexec/.test(e.message));
    assert.equal(fetched, 0);
  } finally { rmSync(noexecDir, { recursive: true, force: true }); }
});

