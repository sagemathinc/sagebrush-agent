// Which binary a host agent's CLI runs (lib/fleet/host/cli-bins.mjs): the pinned release, installed on first use, by
// default; the CLI on PATH only by the runtime's "bin": "path"; the OpenCode pin. A stand-in for fetch serves a made-up
// archive; no network.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { ensureOpencode, onPath, OPENCODE_PIN, pathCandidates, PINNED, probeVersion, resolveCli } from "../lib/fleet/host/cli-bins.mjs";
import { validRuntime } from "../lib/fleet/host/user-clis.mjs";
import { PLATFORMS } from "../scripts/tool-pin.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const sha = (b) => createHash("sha256").update(b).digest("hex");
function member(name, data, mode = 0o644) {
  const h = Buffer.alloc(512);
  h.write(name, 0, 100);
  h.write(mode.toString(8).padStart(7, "0") + "\0", 100);
  h.write("0000000\0", 108);
  h.write("0000000\0", 116);
  h.write(data.length.toString(8).padStart(11, "0") + "\0", 124);
  h.write("00000000000\0", 136);
  h.write("0", 156);
  h.write("ustar\0", 257);
  h.write("00", 263);
  h.write("        ", 148);
  let sum = 0;
  for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  return Buffer.concat([h, data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
}
const OC = Buffer.from("#!/bin/sh\necho 1.19.6\n"), PKG = Buffer.from('{"name":"opencode-linux-x64"}');
const ARCHIVE = gzipSync(Buffer.concat([member("package/bin/opencode", OC, 0o755), member("package/package.json", PKG), Buffer.alloc(1024)]));
const URL0 = "https://registry.npmjs.org/opencode-linux-x64/-/opencode-linux-x64-1.19.6.tgz";
const PIN = { version: "1.19.6", platforms: { "linux-x64": { url: URL0, size: ARCHIVE.length, sha256: sha(ARCHIVE), bin: "bin/opencode", files: { "bin/opencode": { size: OC.length, sha256: sha(OC), exec: true }, "package.json": { size: PKG.length, sha256: sha(PKG) } } } } };
const server = (routes) => { const f = async (url) => { f.calls.push(url); return routes[url] ? new Response(routes[url], { status: 200 }) : new Response("no", { status: 404 }); }; f.calls = []; return f; };

test("the OpenCode pin: a release, every platform from npm's opencode-<platform> package (windows for win32), one executable bin/opencode", () => {
  // (whatever release the weekly bump has moved it to: a release version, and every URL of that version)
  assert.match(OPENCODE_PIN.version, /^\d+\.\d+\.\d+$/);
  assert.deepEqual(Object.keys(OPENCODE_PIN.platforms).sort(), [...PLATFORMS].sort());
  for (const [p, e] of Object.entries(OPENCODE_PIN.platforms)) {
    const npm = p.replace(/^win32-/, "windows-");
    assert.equal(e.url, `https://registry.npmjs.org/opencode-${npm}/-/opencode-${npm}-${OPENCODE_PIN.version}.tgz`, p);
    assert.match(e.sha256, /^[0-9a-f]{64}$/, p);
    assert.match(e.integrity, /^sha512-/, p);
    const bin = p.startsWith("win32-") ? "bin/opencode.exe" : "bin/opencode";
    assert.equal(e.bin, bin, p);
    assert.equal(e.files[bin].sha256, e.binSha256, p);
  }
});

test("OpenCode on first use: fetched once from its pinned URL into its own cache, then served from it", { skip: process.platform !== "linux" }, async () => {
  const env = { XDG_CACHE_HOME: tmpDir("sb-oc-cache-") };
  const f = server({ [URL0]: ARCHIVE });
  const a = await ensureOpencode({ env, pin: PIN, platform: "linux-x64", fetchFn: f });
  assert.match(a.bin, /\/sagebrush-agent\/opencode\/1\.19\.6-linux-x64\/bin\/opencode$/);
  assert.equal(a.version, "1.19.6");
  assert.deepEqual(readFileSync(a.bin), OC);
  assert.deepEqual(await ensureOpencode({ env, pin: PIN, platform: "linux-x64", fetchFn: f }), a);
  assert.equal(f.calls.length, 1);
  await assert.rejects(ensureOpencode({ env, pin: PIN, platform: "freebsd-x64", fetchFn: f }), (e) => e.code === "opencode_platform");
});

test("resolveCli: the pinned one by default (each CLI by its own installer); PATH only with bin: \"path\", its own --version named", async () => {
  const seen = [];
  const pinned = { claude: async () => ({ bin: "/c/claude", version: "2.1.330" }), codex: async (o) => { seen.push(o); return { bin: "/c/codex", version: "0.171.0" }; }, opencode: async () => ({ bin: "/c/opencode", version: "1.19.6" }) };
  assert.deepEqual(await resolveCli({ cli: "claude" }, { pinned, pins: {} }), { bin: "/c/claude", version: "2.1.330", source: "pinned", stale: true }, "no pin date to read: stale");
  const onProgress = () => {};
  assert.deepEqual(await resolveCli({ cli: "codex" }, { pinned, pins: {}, onProgress }), { bin: "/c/codex", version: "0.171.0", source: "pinned", stale: true });
  assert.equal(seen[0].onProgress, onProgress, "progress passed through");
  assert.deepEqual(await resolveCli({ cli: "opencode", bin: "path" }, { pinned, which: () => "/usr/local/bin/opencode", probe: async () => "opencode 1.0.0" }), { bin: "/usr/local/bin/opencode", version: "opencode 1.0.0", source: "path" });
  // (what a PATH binary says: its first line, cut; nothing when it doesn't run)

});

test("validRuntime: bin may only be \"path\"; absent, the pinned binary", () => {
  assert.deepEqual(validRuntime({ cli: "codex", bin: "path" }), { cli: "codex", model: null, args: [], bin: "path" });
  assert.deepEqual(validRuntime({ cli: "codex" }), { cli: "codex", model: null, args: [] });
  for (const bin of ["/usr/bin/codex", "pinned", "", null, true]) assert.equal(validRuntime({ cli: "codex", bin }), null, String(bin));
});

test("the pins and the resolver ship with the agent (package.json files)", () => {
  const files = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).files;
  for (const f of ["lib/opencode-pin.json", "lib/claude-pin.json", "lib/tool-fetch.mjs"]) assert.ok(files.includes(f), f);
});

test("review round 1 (b): PATH by its absolute path only, nothing there is <cli>_missing; the version asked without blocking and cut off; Claude Code's own version checked", { skip: process.platform !== "linux" }, async () => {
  const { mkdirSync, writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const dir = tmpDir("sb-cli-path-");
  const bin = join(dir, "abs"), rel = join(dir, "rel");
  mkdirSync(bin); mkdirSync(rel);
  writeFileSync(join(bin, "opencode"), "#!/bin/sh\necho opencode 2.0.0\n", { mode: 0o755 });
  writeFileSync(join(rel, "opencode"), "#!/bin/sh\necho opencode 1.0.0\n", { mode: 0o755 });
  // (a relative entry is never used; the absolute one is, and its version is the one said)
  // (the relative entry names a real folder from this process's directory: it would be found if relative ones counted)
  const { relative } = await import("node:path");
  const relEntry = relative(process.cwd(), rel);
  assert.equal(onPath("opencode", { PATH: `${relEntry}:${bin}` }), join(bin, "opencode"));
  assert.equal(onPath("opencode", { PATH: relEntry }), null);
  const r = await resolveCli({ cli: "opencode", bin: "path" }, { env: { PATH: `${relEntry}:${bin}` } });
  assert.deepEqual(r, { bin: join(bin, "opencode"), version: "opencode 2.0.0", source: "path" });
  await assert.rejects(resolveCli({ cli: "codex", bin: "path" }, { env: { PATH: bin } }), (e) => e.code === "codex_missing");
  // (a --version that never ends: killed at the limit, null; the event loop keeps running meanwhile)
  writeFileSync(join(bin, "stuck"), "#!/bin/sh\ntrap '' TERM\nsleep 30\n", { mode: 0o755 });
  let ticks = 0;
  const iv = setInterval(() => { ticks++; }, 10);
  const t0 = Date.now();
  assert.equal(await probeVersion(join(bin, "stuck"), { limitMs: 300 }), null);
  clearInterval(iv);
  assert.ok(Date.now() - t0 < 3000 && ticks >= 10, `not blocking: ${ticks} ticks in ${Date.now() - t0} ms`);
  // (Claude Code that isn't the pinned release, even from node_modules: refused claude_version)
  await assert.rejects(PINNED.claude({ binary: () => "/x/claude", probe: async () => "0.0.1 (Claude Code)", env: {} }), (e) => e.code === "claude_version");
});

test("review round 1 (b): a fresh machine with no cache folder at all: the first use makes it and installs", { skip: process.platform !== "linux" }, async () => {
  const { join } = await import("node:path");
  const env = { XDG_CACHE_HOME: join(tmpDir("sb-oc-fresh-"), "no", "cache", "yet") };
  const f = server({ [URL0]: ARCHIVE });
  const a = await ensureOpencode({ env, pin: PIN, platform: "linux-x64", fetchFn: f });
  assert.deepEqual(readFileSync(a.bin), OC);
});

test("automated final round at c7c014d (2, 4): a PATH entry with a link then \"..\" goes where the system goes; one that can't run at all (its interpreter missing) is passed over for the next", { skip: process.platform !== "linux" }, async () => {
  const { chmodSync, mkdirSync, symlinkSync, writeFileSync } = await import("node:fs");
  const root = tmpDir("sb-cli-path-");
  // (shell scripts: node itself would tidy its script's path lexically, as the system doesn't)
  const fake = (dir, v, shebang = "#!/bin/sh") => { mkdirSync(dir, { recursive: true }); const f = join(dir, "opencode"); writeFileSync(f, `${shebang}\necho ${v}\n`); chmodSync(f, 0o755); };
  // (root/a/link -> root/b/c; PATH entry root/a/link/..: the system looks in root/b, not root/a)
  fake(join(root, "a"), "1.0.0");
  fake(join(root, "b"), "2.0.0");
  mkdirSync(join(root, "b", "c"), { recursive: true });
  symlinkSync(join(root, "b", "c"), join(root, "a", "link"));
  const entryDir = `${join(root, "a", "link")}/..`;
  const r = await resolveCli({ cli: "opencode", bin: "path" }, { env: { PATH: entryDir } });
  assert.equal(r.version, "2.0.0");
  assert.equal(r.bin, `${entryDir}/opencode`);
  // (a script whose interpreter is missing, then a working one: the working one, as the system's own lookup runs)
  fake(join(root, "broken"), "0.0.0", "#!/nonexistent/interpreter");
  fake(join(root, "good"), "2.0.0");
  const env = { PATH: `${join(root, "broken")}:${join(root, "good")}` };
  assert.deepEqual(pathCandidates("opencode", env), [join(root, "broken", "opencode"), join(root, "good", "opencode")]);
  const r2 = await resolveCli({ cli: "opencode", bin: "path" }, { env });
  assert.deepEqual([r2.bin, r2.version], [join(root, "good", "opencode"), "2.0.0"]);
  // (none that can run: <cli>_missing)
  await assert.rejects(resolveCli({ cli: "opencode", bin: "path" }, { env: { PATH: join(root, "broken") } }), (e) => e.code === "opencode_missing");
});

test("automated final round at f649614 (2): PATH's binary is asked its version from where the turns run (cwd), as a shim that picks its release by folder answers them", { skip: process.platform !== "linux" }, async () => {
  const { chmodSync, mkdirSync, writeFileSync } = await import("node:fs");
  const root = tmpDir("sb-cli-cwd-");
  mkdirSync(join(root, "bin"));
  const shim = join(root, "bin", "opencode");
  writeFileSync(shim, "#!/bin/sh\nif [ -f ./marker ]; then echo 2.0.0; else echo 1.0.0; fi\n");
  chmodSync(shim, 0o755);
  mkdirSync(join(root, "home"));
  writeFileSync(join(root, "home", "marker"), "");
  const env = { PATH: join(root, "bin") };
  assert.equal((await resolveCli({ cli: "opencode", bin: "path" }, { env, cwd: join(root, "home") })).version, "2.0.0");
  assert.equal((await resolveCli({ cli: "opencode", bin: "path" }, { env, cwd: root })).version, "1.0.0");
});
