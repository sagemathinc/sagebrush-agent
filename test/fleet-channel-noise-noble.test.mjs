// The pure-JS adapter (crypto-noble.mjs, pinned @noble) for noise-core.mjs: the same known-answer vectors as the
// node:crypto adapter, for both suites, and handshakes across the two adapters in both directions (a browser initiator
// against a host responder is the path that matters). Also: noise-core.mjs and crypto-noble.mjs import nothing from
// node:, so a browser bundle can take them.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { FleetError } from "../lib/fleet/index.mjs";
import { makeNoise, SUITES } from "../lib/fleet/channel/noise-core.mjs";
import { nobleCrypto, x25519KeyFromPrivateNoble, x25519GenerateNoble } from "../lib/fleet/channel/crypto-noble.mjs";
import * as nodeNoise from "../lib/fleet/channel/noise.mjs";

const noble = makeNoise(nobleCrypto);
const hx = (h) => Uint8Array.from(Buffer.from(h, "hex")), toHex = (b) => Buffer.from(b).toString("hex");
const code = (fn) => { try { fn(); } catch (e) { if (e instanceof FleetError) return e.code; throw e; } return "ok"; };
const EMPTY = new Uint8Array(0), P = new TextEncoder().encode("prologue");
const VECTORS = {
  chachapoly: JSON.parse(readFileSync(new URL("./fixtures/noise-ik-25519-chachapoly-sha256.json", import.meta.url), "utf8")).vectors,
  aesgcm: JSON.parse(readFileSync(new URL("./fixtures/noise-ik-25519-aesgcm-sha256.json", import.meta.url), "utf8")).vectors,
};

for (const suite of ["chachapoly", "aesgcm"]) {
  test(`@noble adapter, ${suite}: cacophony's and snow's vectors, every message, both roles, and the handshake hash`, () => {
    const V = VECTORS[suite];
    assert.deepEqual(V.map((v) => v.source), ["cacophony", "snow"]);
    for (const v of V) {
      assert.equal(v.protocol_name, SUITES[suite]);
      const key = (h) => x25519KeyFromPrivateNoble(hx(h));
      const I = noble.initiator({ suite, s: key(v.init_static), rs: hx(v.init_remote_static), prologue: hx(v.init_prologue), ephemeral: key(v.init_ephemeral) });
      const R = noble.responder({ suite, s: key(v.resp_static), prologue: hx(v.resp_prologue), ephemeral: key(v.resp_ephemeral) });
      const m = v.messages;
      const m1 = I.writeMessage1(hx(m[0].payload));
      assert.equal(toHex(m1), m[0].ciphertext, `${v.source}: message 1`);
      const r1 = R.readMessage1(m1);
      assert.equal(toHex(r1.payload), m[0].payload);
      assert.equal(toHex(r1.rs), toHex(key(v.init_static).raw), "the responder learns the initiator's static key");
      const r2 = R.writeMessage2(hx(m[1].payload));
      assert.equal(toHex(r2.message), m[1].ciphertext, `${v.source}: message 2`);
      const i2 = I.readMessage2(r2.message);
      assert.equal(toHex(i2.payload), m[1].payload);
      if (v.handshake_hash) assert.deepEqual([toHex(i2.handshakeHash), toHex(r2.handshakeHash)], [v.handshake_hash, v.handshake_hash]);
      for (let j = 2; j < m.length; j++) {
        const [tx, rx] = j % 2 === 0 ? [i2.send, r2.receive] : [r2.send, i2.receive];
        const ct = tx.encrypt(EMPTY, hx(m[j].payload));
        assert.equal(toHex(ct), m[j].ciphertext, `${v.source}: transport ${j}`);
        assert.equal(toHex(rx.decrypt(EMPTY, ct)), m[j].payload);
      }
    }
  });

  test(`across adapters, ${suite}: a @noble initiator with a node responder, and the reverse, agree byte for byte both ways`, () => {
    for (const [I_, R_, iKey, rKey, what] of [
      [noble, nodeNoise, x25519GenerateNoble, nodeNoise.x25519Generate, "browser initiator, host responder"],
      [nodeNoise, noble, nodeNoise.x25519Generate, x25519GenerateNoble, "node initiator, @noble responder"],
    ]) {
      const s = iKey(), rs = rKey();
      const I = I_.initiator({ suite, s, rs: rs.raw, prologue: P });
      const R = R_.responder({ suite, s: rs, prologue: P });
      const r1 = R.readMessage1(I.writeMessage1(new TextEncoder().encode("hello")));
      assert.equal(new TextDecoder().decode(r1.payload), "hello", what);
      assert.equal(toHex(r1.rs), toHex(s.raw), `${what}: the responder learns the initiator's key`);
      const r2 = R.writeMessage2(new TextEncoder().encode("hi"));
      const i2 = I.readMessage2(r2.message);
      assert.equal(new TextDecoder().decode(i2.payload), "hi", what);
      assert.equal(toHex(i2.handshakeHash), toHex(r2.handshakeHash), `${what}: one handshake hash`);
      for (let j = 0; j < 3; j++) {
        const up = Uint8Array.of(j, 1, 2, 3), down = Uint8Array.of(j, 9);
        assert.deepEqual(r2.receive.decrypt(EMPTY, i2.send.encrypt(EMPTY, up)), up, `${what}: up ${j}`);
        assert.deepEqual(i2.receive.decrypt(EMPTY, r2.send.encrypt(EMPTY, down)), down, `${what}: down ${j}`);
      }
    }
  });
}

test("@noble adapter: a forged transport message is refused and the half is dead; an all-zero (low-order) peer key gives no secret", () => {
  const s = x25519GenerateNoble(), rs = x25519GenerateNoble();
  const I = noble.initiator({ suite: "aesgcm", s, rs: rs.raw, prologue: P });
  const R = noble.responder({ suite: "aesgcm", s: rs, prologue: P });
  R.readMessage1(I.writeMessage1(EMPTY));
  const r2 = R.writeMessage2(EMPTY), i2 = I.readMessage2(r2.message);
  const ct = i2.send.encrypt(EMPTY, Uint8Array.of(1, 2, 3));
  ct[0] ^= 1;
  assert.equal(code(() => r2.receive.decrypt(EMPTY, ct)), "bad_signature");
  assert.equal(code(() => r2.receive.decrypt(EMPTY, i2.send.encrypt(EMPTY, EMPTY))), "bad_form", "dead after a failure");
  // (a low-order point: the key's dh gives nothing, and the handshake refuses it on that token)
  assert.equal(s.dh(new Uint8Array(32)), null);
  const J = noble.initiator({ suite: "aesgcm", s, rs: new Uint8Array(32), prologue: P });
  assert.equal(code(() => J.writeMessage1(EMPTY)), "bad_signature");
});

test("a Node process that imports only noise.mjs has the fleet core's crypto backend, as before the split", () => {
  const r = spawnSync(process.execPath, ["--input-type=module", "-e",
    'await import("./lib/fleet/channel/noise.mjs"); const { sha256 } = await import("./lib/fleet/core/bytes.mjs"); const h = await sha256(new Uint8Array(0)); console.log(Buffer.from(h).toString("hex"));'], { cwd: new URL("..", import.meta.url), encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

test("@noble keys: a private key is 32 bytes and copied (wiping the caller's buffer changes nothing); generated keys differ", () => {
  assert.throws(() => x25519KeyFromPrivateNoble(new Uint8Array(31)));
  const sk = Uint8Array.from({ length: 32 }, (_, i) => i + 1), peer = x25519GenerateNoble();
  const k = x25519KeyFromPrivateNoble(sk);
  const before = toHex(k.dh(peer.raw));
  sk.fill(0);
  assert.equal(toHex(k.dh(peer.raw)), before);
  assert.equal(toHex(k.dh(peer.raw)), toHex(peer.dh(k.raw)), "both sides derive one secret");
  assert.notEqual(toHex(x25519GenerateNoble().raw), toHex(x25519GenerateNoble().raw));
});

/** `src` with its comments blanked (a comment can sit anywhere, an import's parentheses included). */
const uncomment = (src) => src.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1");
/** Every module specifier in `src`: static `import … from`, `export … from`, side-effect `import "x"`, and `import("x")`. */
export const specifiers = (raw, src = uncomment(raw)) => [
  ...src.matchAll(/^\s*(?:import|export)\b[^;]*?\bfrom\s+["']([^"']+)["']/gm),
  ...src.matchAll(/^\s*import\s+["']([^"']+)["']/gm),
  ...src.matchAll(/\bimport\s*\(\s*["'`]([^"'`]+)["'`]/g), // (with or without options after it)
].map((m) => m[1]);

test("the import walk sees every form of import: from, a side-effect import, and a dynamic import() (with options, or a template literal)", () => {
  assert.deepEqual(specifiers('import { a } from "./a.mjs";\nimport "node:path";\nexport { b } from "./b.mjs";\nconst c = await import("node:fs");\nawait import("node:os", {});\nawait import(`node:url`);\nawait import(/* a comment */ "node:util", {});\n').sort(),
    ["./a.mjs", "./b.mjs", "node:fs", "node:os", "node:path", "node:url", "node:util"]);
});

test("browser-safe at run time: a fresh Node process loads noise-core.mjs and crypto-noble.mjs with node: imports from lib/ refused", () => {
  // (the loader itself judges every import that runs at load, however it's written; @noble's own files are left to the
  //  bundler's browser conditions, so only imports made from this repo's lib/ are refused)
  const hook = `data:text/javascript,${encodeURIComponent('export async function resolve(s, c, n) { if ((s.startsWith("node:") || s === "ws" || s === "zod") && String(c.parentURL ?? "").includes("/lib/fleet/")) throw new Error("BROWSER-UNSAFE " + s + " from " + c.parentURL); return n(s, c); }')}`;
  const reg = `data:text/javascript,${encodeURIComponent(`import { register } from "node:module"; register(${JSON.stringify(hook)});`)}`;
  const r = spawnSync(process.execPath, ["--import", reg, "--input-type=module", "-e",
    'await import("./lib/fleet/channel/noise-core.mjs"); await import("./lib/fleet/channel/crypto-noble.mjs"); console.log("loaded");'], { cwd: new URL("..", import.meta.url), encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), "loaded");
});

test("browser-safe: noise-core.mjs and crypto-noble.mjs import nothing from node: (directly or through their imports)", () => {
  const seen = new Set();
  const walk = (url) => {
    if (seen.has(url.href)) return;
    seen.add(url.href);
    for (const spec of specifiers(readFileSync(url, "utf8"))) {
      assert.ok(!spec.startsWith("node:"), `${url.pathname} imports ${spec}`);
      if (spec.startsWith(".")) walk(new URL(spec, url));
    }
  };
  walk(new URL("../lib/fleet/channel/noise-core.mjs", import.meta.url));
  walk(new URL("../lib/fleet/channel/crypto-noble.mjs", import.meta.url));
  assert.ok(seen.size >= 3, "the walk reached the core's own imports");
});
