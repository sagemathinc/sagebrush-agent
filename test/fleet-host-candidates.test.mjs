// A host's candidate list (sb.host-candidates.v1): the rules the shared fixtures reach only through the schema, checked
// on the core alone. parseAddr re-checks every addr rule itself (a schema pattern is a bound, not the parser), and the
// signing side refuses what the verifier would.
import assert from "node:assert/strict";
import { test } from "node:test";
import { FleetError, FLEET_LISTEN_PORT, deriveKeyPair, keyFromSeed, newId, parseAddr, sealHostCandidates } from "../lib/fleet/index.mjs";

const code = (fn) => { try { fn(); return "ok"; } catch (e) { if (e instanceof FleetError) return e.code; throw e; } };
const codeAsync = async (fn) => { try { await fn(); return "ok"; } catch (e) { if (e instanceof FleetError) return e.code; throw e; } };

test("parseAddr: the one canonical spelling, and each address class", () => {
  const ok = {
    "wss://h1.agents.sagebrush.dev": "name", "wss://agents.corp.internal:8443": "name", "wss://10.1.2.3": "private", "ws://172.31.255.1:7780": "private",
    "ws://192.168.1.20:7780": "private", "tcp://100.64.0.1:7780": "cgnat", "ws://[fd00:12::5]:7780": "ula", "wss://8.8.8.8": "public",
    "wss://[2001:db8::1]/fleet/v1": "public", "wss://127.0.0.1": "loopback", "wss://localhost": "loopback", "wss://a.localhost": "loopback",
    "wss://[::1]": "loopback", "wss://0.0.0.0": "unspecified", "wss://[::]": "unspecified", "wss://169.254.0.1": "link-local", "wss://[fe80::1]": "link-local",
    "wss://224.0.0.1": "reserved", "wss://[::ffff:a00:1]": "mapped", "wss://[64:ff9b::7f00:1]": "nat64", "wss://[2002:7f00:1::]": "6to4",
    "wss://[64:ff9b:1::1]": "nat64", "wss://[64:ff9b:2::1]": "public", "wss://[fc00::1]": "ula", "wss://[fe00::1]": "public", "wss://172.32.0.1": "public", "wss://100.128.0.1": "public",
  };
  for (const [a, cls] of Object.entries(ok)) assert.equal(parseAddr(a).cls, cls, a);
  assert.deepEqual({ ...parseAddr("ws://10.128.0.5:7780"), ip: null }, { scheme: "ws", host: "10.128.0.5", ip: null, cls: "private", port: FLEET_LISTEN_PORT, path: "" });
  for (const a of [
    "wss://user@h1.example.org", "wss://user:pw@h1.example.org", "wss://h1.example.org/x?y=1", "wss://h1.example.org/#x", "wss://h1.example.org?x",
    "https://h1.example.org", "WSS://h1.example.org", "wss://H1.example.org", "wss://h1.example.org.", "wss://h1", "wss://h1.2.3", "wss://h1.0x1f",
    "wss://h1.example.org:443", "ws://10.0.0.1:80", "wss://h1.example.org:0", "wss://h1.example.org:65536", "wss://h1.example.org:07780",
    "tcp://h1.example.org", "tcp://h1.example.org:7780/x", "wss://h1.example.org/", "wss://h1.example.org//x", "wss://h1.example.org/./x",
    "wss://010.0.0.1", "wss://10.0.0", "wss://256.0.0.1", "wss://[FD00::1]", "wss://[fd00:0::1]", "wss://[fd00::1%eth0]", "wss://[::ffff:10.0.0.1]",
    "wss://[fd00::1", "wss://h1.example.org/" + "a".repeat(236), "wss://h1.example.org/x y", "wss://hé.example.org", "wss://-a.example.org",
  ]) assert.equal(code(() => parseAddr(a)), "bad_form", a);
  assert.equal(code(() => parseAddr("wss://h1.example.org/" + "a".repeat(235))), "ok");
});

test("sealHostCandidates refuses what openHostCandidates would", async () => {
  const H = keyFromSeed(new Uint8Array(32).fill(6)), host = newId(), peer = newId();
  const peerKey = await deriveKeyPair(new Uint8Array(32).fill(1));
  const header = { fleet: newId(), aud: "https://dev.sagebrush.space", host, cert: "A".repeat(43), rev: 1, at_ms: 1_000, not_after_ms: 2_000 };
  const signer = { kind: "host", id: host, alg: "ed25519", key: H.key };
  const tunnel = { audience: "browser", kind: "tunnel", addr: "wss://h1.agents.sagebrush.dev", proto: "wss" };
  const priv = { audience: "host", kind: "private", addr: "ws://10.128.0.5:7780", net: "gcp:projects/lab/networks/default", proto: "wss+noise" };
  const seal = (browser, hostList, extra = {}) => codeAsync(() => sealHostCandidates({ ...header, ...extra }, browser, hostList ? [{ to: peer, encRaw: peerKey.raw, candidates: hostList }] : [], signer, H));
  assert.equal(await seal([tunnel], [priv]), "ok");
  assert.equal(await seal([tunnel], [{ ...priv, net: undefined }].map(({ net, ...c }) => c)), "bad_form");
  assert.equal(await seal([tunnel], [{ ...priv, addr: "ws://127.0.0.1:7780" }]), "bad_form");
  assert.equal(await seal([priv]), "bad_form");
  assert.equal(await seal([tunnel], [{ audience: "host", kind: "url", addr: "wss://10.1.2.3:8443", proto: "wss+noise" }]), "bad_form");
  assert.equal(await seal([{ ...tunnel, kind: "url", addr: "wss://10.1.2.3:8443" }]), "ok");
  assert.equal(await seal([tunnel], [tunnel]), "bad_form");
  assert.equal(await seal([tunnel], null, { not_after_ms: 1_000 + 24 * 3600_000 + 1 }), "bad_form");
  assert.equal(await codeAsync(() => sealHostCandidates(header, [tunnel], [{ to: host, encRaw: peerKey.raw, candidates: [priv] }], signer, H)), "bad_form");
});
