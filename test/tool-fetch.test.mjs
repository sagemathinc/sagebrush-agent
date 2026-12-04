// Install on first use (lib/tool-fetch.mjs, the coordinator's GO, the security review's J1-J6): one path for every
// pinned vendor program; here Claude Code through it (lib/claude-cli.mjs ensureClaude, cachedClaude). A stand-in for
// fetch serves made-up archives; no network.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { cachedClaude, CLAUDE_PINNED, claudeBinary, claudeCacheDir, ensureClaude } from "../lib/claude-cli.mjs";
import { FETCH } from "../lib/codex-fetch.mjs";
import { ensurePinned, toolCacheRoot, ToolFetchError } from "../lib/tool-fetch.mjs";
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
