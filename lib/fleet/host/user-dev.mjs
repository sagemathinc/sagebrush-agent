// DEV / M0 only (William, Nov 30 2026: a first "hello world" over an ssh port forward, no Cloudflare, no new crypto):
// a user-mode host paired to a LOCAL fixture fleet instead of a service. Real pairing (pair.mjs) is unchanged.
//
//   host --user dev-keys              the host's keys (made here, never moved) and a host id: one JSON line, public only
//   host --user dev-import <bundle>   the fixture fleet (auth's `fleet dev-init`): { v: 1, aud, fleet, entries, cert, grant }
//                                     (all public, signed objects). The certificate must name THIS host's id and keys;
//                                     the chain must replay; then the identity is written (pairWrite) and the bundle kept
//   host --user run                   with <state>/dev-service.json present, the chain and grant reads are served from it,
//                                     in process (devFetch), re-read at every request: the fixture can grow (a second
//                                     device's enrollment) without a restart. The host says so: {warning: "dev_service"}.

import fs from "node:fs";
import { join } from "node:path";
import { b64, canonBytes, enc, hostFingerprint, isId, newId, refuse, replayChain, unb64 } from "../index.mjs";
import { parseChainTarget } from "../core/chain-service.mjs";
import { grantReadBody } from "../core/grant-service.mjs";
import { pairWrite, takeOwnership, verifyCertFor } from "./identity.mjs";
import { writeDurable } from "./store.mjs";

export const DEV_SERVICE = "dev-service.json";
const DEV_HOST = "dev-host.json";
const BUNDLE_MAX = 4 * 1024 * 1024;

/** This host's id for the fixture: made once, kept in <state>/dev-host.json. */
function devHostId(s) {
  try { const v = JSON.parse(fs.readFileSync(join(s, DEV_HOST), "utf8")); if (isId(v?.host)) return v.host; } catch { /* (none yet) */ }
  const host = newId();
  writeDurable(s, DEV_HOST, JSON.stringify({ host }));
  return host;
}

/** `dev-keys`: { v: 1, host, sign_key, enc_key, fingerprint } (public). pairDeps: user-mode.mjs userPairDeps(s). */
export async function devKeys(s, pairDeps) {
  const st = await pairDeps.classify(pairDeps.paths);
  if (st.state !== "FRESH" && st.state !== "PAIRING") refuse("not_granted", `dev-keys: the identity is ${st.state}`);
  const host = devHostId(s), k = st.keys;
  return { v: 1, host, sign_key: b64(k.sign.raw), enc_key: b64(k.enc.raw), fingerprint: b64(await hostFingerprint(host, k.sign.raw, k.enc.raw)) };
}

/** A fixture bundle's shape (public, signed objects only), or a refusal. */
export function parseBundle(text) {
  let b;
  try { b = JSON.parse(text); } catch { refuse("bad_form", "the bundle isn't JSON"); }
  const keys = b && typeof b === "object" && !Array.isArray(b) ? Object.keys(b).sort().join() : "";
  if (keys !== "aud,cert,entries,fleet,grant,v" || b.v !== 1 || typeof b.aud !== "string" || !isId(b.fleet) || typeof b.cert !== "string"
    || !Array.isArray(b.entries) || b.entries.length === 0 || !b.entries.every((e) => typeof e === "string") || typeof b.grant !== "string") {
    refuse("bad_form", "the bundle's shape: { v: 1, aud, fleet, entries: [string], cert, grant }");
  }
  return b;
}

/**
 * `dev-import <bundle>`: under the host's lock, on a FRESH host, the chain replayed, the certificate checked against
 * this host's id and keys at that chain's head, the identity written; the bundle kept for devFetch.
 */
export async function devImport(s, pairDeps, bundlePath) {
  const st0 = fs.statSync(bundlePath);
  if (!st0.isFile() || st0.size > BUNDLE_MAX) refuse("bad_form", "the bundle isn't a file of at most 4 MiB");
  const text = fs.readFileSync(bundlePath, "utf8");
  const b = parseBundle(text);
  const lock = await takeOwnership(pairDeps.paths, { rootUid: pairDeps.rootUid });
  try {
    const st = await pairDeps.classify(pairDeps.paths);
    if (st.state !== "FRESH" && st.state !== "PAIRING") refuse("not_granted", `dev-import: the identity is ${st.state}`);
    const host = devHostId(s);
    const entries = b.entries.map((e) => enc(e));
    const chain = await replayChain(entries, { aud: b.aud, fleet: b.fleet });
    const pin = { fleet: b.fleet, aud: b.aud, seq: chain.seq, hash: chain.head };
    const certBytes = unb64(b.cert);
    const cert = await verifyCertFor(certBytes, st.keys, pin, chain).catch(() => refuse("not_granted", "the certificate isn't this host's keys in this chain"));
    if (cert.body.host !== host) refuse("not_granted", "the certificate names another host id than dev-keys gave");
    await pairWrite(pairDeps.paths, { keys: st.keys, entries, pin, certBytes }, { rootUid: pairDeps.rootUid });
    writeDurable(s, DEV_SERVICE, text);
    return { v: 1, paired: true, host, fleet: b.fleet, aud: b.aud, seq: chain.seq };
  } finally { await lock.release(); }
}

/**
 * The service's two host reads, in process, from <state>/dev-service.json (read at every request): GET /host/chain
 * (pages, as chain-service.mjs) and GET /host/grant (the bundle's one grant, at its own gen). Anything else is a 404.
 */
export function devFetch(s) {
  return async (url) => {
    const u = new URL(url);
    let b;
    try { b = parseBundle(fs.readFileSync(join(s, DEV_SERVICE), "utf8")); } catch { return new Response(JSON.stringify({ error: "unavailable" }), { status: 503 }); }
    if (u.pathname === "/api/fleet/v1/host/chain") {
      let after;
      try { after = parseChainTarget(`${u.pathname}${u.search}`); } catch { return new Response(JSON.stringify({ error: "bad_form" }), { status: 400 }); }
      return new Response(canonBytes({ entries: b.entries.slice(after + 1, after + 257), head: b.entries.length - 1 }), { status: 200 });
    }
    if (u.pathname === "/api/fleet/v1/host/grant") {
      const gen = JSON.parse(b.grant).body.gen;
      const want = u.searchParams.get("gen");
      if (want !== null && Number(want) !== gen) return new Response(JSON.stringify({ error: "no_grant" }), { status: 404 });
      return new Response(grantReadBody({ gen, bytes: b.grant, result: null }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  };
}
