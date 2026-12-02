// peer-resolve.mjs: peers.json, a lookup of where a peer host is reached (never a trust root: dialPeer verifies the
// certificate against the chain), read afresh at every resolve; a corrupt source throws, an unknown host is null.
import assert from "node:assert/strict";
import { test } from "./host-linux-only.mjs";
import { chmodSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { b64, newId } from "../lib/fleet/index.mjs";
import { PEERS_FILE, PEERS_MAX, firstOf, peersFile } from "../lib/fleet/host/peer-resolve.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const dirFor = () => tmpDir("sb-peers-");
const write = (dir, doc, mode = 0o600) => {
  const p = join(dir, PEERS_FILE);
  writeFileSync(p, typeof doc === "string" ? doc : JSON.stringify(doc), { mode });
  chmodSync(p, mode);
  return p;
};
const cert = (k) => new Uint8Array(64).fill(k);

test("peers.json: a known host's certificate bytes and urls in order (urls the dial would refuse dropped); unknown host, no file or no host id: null; an edit counts at the next resolve", async () => {
  const dir = dirFor();
  const resolve = peersFile({ stateDir: dir });
  const a = newId(), b = newId();
  assert.equal(await resolve(a), null, "no file: null");
  write(dir, { v: 1, peers: { [a]: { cert: b64(cert(1)), urls: ["ws://10.0.0.5:7780", "http://10.0.0.5:7780", "wss://a.example:8443", "ws://10.0.0.5:7780/fleet/v1/peer", "wss://[fd00::5]:7780"] } } });
  const r = await resolve(a);
  assert.deepEqual([...r.certBytes], [...cert(1)]);
  assert.deepEqual(r.urls, ["ws://10.0.0.5:7780", "wss://a.example:8443", "wss://[fd00::5]:7780"], "in order; http and a path dropped");
  assert.equal(await resolve(b), null, "a host not in the file: null");
  assert.equal(await resolve("not-an-id"), null);
  assert.equal(await resolve("__proto__"), null);
  // (a url of the dial's form whose port no dial takes is dropped too, so the working one behind it is tried)
  write(dir, { v: 1, peers: { [a]: { cert: b64(cert(4)), urls: ["ws://10.0.0.5:99999", "ws://10.0.0.5:7780"] } } });
  assert.deepEqual((await resolve(a)).urls, ["ws://10.0.0.5:7780"]);
  write(dir, { v: 1, peers: { [a]: { cert: b64(cert(2)), urls: [] }, [b]: { cert: b64(cert(3)), urls: ["ws://10.0.0.6:7780"] } } });
  assert.deepEqual([...(await resolve(a)).certBytes], [...cert(2)], "read afresh: the edit");
  assert.deepEqual((await resolve(a)).urls, [], "no usable url: the entry, with none");
  assert.deepEqual((await resolve(b)).urls, ["ws://10.0.0.6:7780"]);
});

test("peers.json that is corrupt throws (bad_form), so nothing is dialed from it: another mode, another owner, a symlink, over the bound, not JSON, another shape, a bad host id, a bad entry", async () => {
  const a = newId();
  const good = { v: 1, peers: { [a]: { cert: b64(cert(1)), urls: ["ws://10.0.0.5:7780"] } } };
  const bad = async (doc, why, { mode = 0o600, uid } = {}) => {
    const dir = dirFor();
    write(dir, doc, mode);
    await assert.rejects(peersFile({ stateDir: dir, ...(uid !== undefined ? { uid } : {}) })(a), (e) => e.code === "bad_form", why);
  };
  await bad(good, "mode 0644", { mode: 0o644 });
  await bad(good, "mode 0640", { mode: 0o640 });
  await bad(good, "mode 0400", { mode: 0o400 });
  await bad(good, "another owner", { uid: process.getuid() + 1 });
  await bad("{", "not JSON");
  // (well-formed JSON padded past the bound, so only the bound can refuse it)
  const padded = JSON.stringify(good); await bad(padded + " ".repeat(PEERS_MAX + 1 - padded.length), "over PEERS_MAX");
  await bad({ v: 2, peers: {} }, "another version");
  await bad({ v: 1, peers: {}, extra: 1 }, "an extra key");
  await bad({ v: 1, peers: [] }, "peers an array");
  await bad({ v: 1, peers: { "not-an-id": { cert: "AA", urls: [] } } }, "a key that isn't a host id");
  await bad({ v: 1, peers: { [a]: { cert: b64(cert(1)) } } }, "no urls");
  await bad({ v: 1, peers: { [a]: { cert: b64(cert(1)), urls: [], extra: 1 } } }, "an extra entry key");
  await bad({ v: 1, peers: { [a]: { cert: "", urls: [] } } }, "an empty cert");
  await bad({ v: 1, peers: { [a]: { cert: "!!!", urls: [] } } }, "a cert that isn't base64url");
  await bad({ v: 1, peers: { [a]: { cert: b64(cert(1)), urls: "ws://10.0.0.5:7780" } } }, "urls not a list");
  await bad({ v: 1, peers: { [a]: { cert: b64(cert(1)), urls: [7] } } }, "a url not a string");
  await bad({ v: 1, peers: { [a]: { cert: b64(cert(1)), urls: Array.from({ length: 17 }, (_, i) => `ws://10.0.0.${i}:7780`) } } }, "17 urls");
  // (a symlink to a good file elsewhere: refused, never followed)
  const dir = dirFor(), elsewhere = dirFor();
  symlinkSync(write(elsewhere, good), join(dir, PEERS_FILE));
  await assert.rejects(peersFile({ stateDir: dir })(a), (e) => e.code === "bad_form", "a symlink");
});

test("firstOf: the first source with an answer wins, in order; all null is null; a source that throws throws", async () => {
  const calls = [];
  const src = (name, answer) => async (h) => { calls.push(name); if (answer instanceof Error) throw answer; return answer; };
  const hit = { certBytes: cert(1), urls: [] }, other = { certBytes: cert(2), urls: [] };
  assert.equal(await firstOf(src("a", null), src("b", hit), src("c", other))("h"), hit);
  assert.deepEqual(calls, ["a", "b"], "c never asked");
  assert.equal(await firstOf(src("a", null), src("b", undefined))("h"), null);
  await assert.rejects(firstOf(src("a", null), src("b", Object.assign(new Error("x"), { code: "bad_form" })))("h"), (e) => e.code === "bad_form");
});
