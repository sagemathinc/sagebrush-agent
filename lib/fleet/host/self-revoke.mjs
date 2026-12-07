// The host's self-revoke, from its side: `sagebrush-agent host --user revoke` (Open in Sagebrush, a GPU machine's stop).
// The pod agent runs it after the host has stopped: the host's own pairing is revoked at the fleet service
// (core/host-revoke-service.mjs, POST /api/fleet/v1/host/revoke, signed by the host's certified key at its current
// generation), and then marked revoked here, so this host never serves under that pairing again.
//
// One JSON line out, never interactive. Exit 0: revoked, already revoked (here or at the service), or nothing to revoke
// (no pairing); 1: the service didn't confirm (the line says why; running it again is safe); 3: the state is held (the
// host is running: stop it first). The order is service first, then the local mark: a crash between the two leaves a
// host the service already refuses, and the next run finds it "already" there and marks it here.

import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { HOST_REVOKE_ROUTE, hostRevokeBody } from "../core/host-revoke-service.mjs";
import { signRequest } from "../request.mjs";

export const REVOKE_TIMEOUT_MS = 10_000;
const ANSWER_MAX = 4096;

/**
 * One revoke request. o: { origin (the pin's audience, https), aud, host, key (the host's sign key), gen, fetch, now,
 * nonce, setTimer, clearTimer }. -> { ok: true, already } | { ok: false, code }.
 */
export async function requestRevoke(o) {
  const u = new URL(o.origin);
  if (u.protocol !== "https:") return { ok: false, code: "bad_origin" };
  const body = hostRevokeBody(o.host);
  const header = signRequest({ aud: o.aud, method: "POST", target: HOST_REVOKE_ROUTE, body, host: o.host, key: o.key,
    fields: { gen: Math.max(1, o.gen), ts: (o.now ?? Date.now)(), nonce: (o.nonce ?? (() => randomBytes(16).toString("base64url")))() } });
  const ac = new AbortController();
  const setTimer = o.setTimer ?? setTimeout, clearTimer = o.clearTimer ?? clearTimeout;
  const t = setTimer(() => ac.abort(), REVOKE_TIMEOUT_MS);
  try {
    const r = await (o.fetch ?? globalThis.fetch)(`${u.origin}${HOST_REVOKE_ROUTE}`, {
      method: "POST", headers: { "sagebrush-sig": header, "content-type": "application/json" }, body, redirect: "manual", signal: ac.signal,
    });
    let v = null;
    try {
      const b = new Uint8Array(await r.arrayBuffer());
      if (b.length <= ANSWER_MAX) v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(b));
    } catch { /* (no answer body) */ }
    // (revoked only when the service says so, directly: a redirect or any other 200 isn't its answer)
    if (r.status === 200 && !r.redirected && v?.revoked === true && typeof v.already === "boolean") return { ok: true, already: v.already };
    const code = typeof v?.error === "string" && /^[a-z][a-z0-9_]{0,39}$/.test(v.error) ? v.error : `status_${r.status}`;
    return { ok: false, code };
  } catch (e) {
    return { ok: false, code: e?.name === "AbortError" ? "timed_out" : "transport" };
  } finally { clearTimer(t); }
}

/**
 * The command. s: the state directory. o (tests): { uid, out, paths, takeOwnership, classify, machineId, openStore,
 * markRevoked, fetch, now, nonce }. Returns the exit code.
 */
export async function userRevoke(s, o = {}) {
  const uid = o.uid ?? process.getuid();
  const say = (x) => (o.out ?? ((l) => { process.stdout.write(`${l}\n`); }))(JSON.stringify({ v: 1, ...x }));
  const id = await import("./identity.mjs");
  const um = await import("./user-mode.mjs");
  const paths = o.paths ?? um.userPaths(s);
  let lock;
  try { lock = await (o.takeOwnership ?? id.takeOwnership)(paths, { rootUid: uid }); } catch (e) {
    say({ revoke_failed: e?.code === "in_progress" ? "locked" : "lock" });
    return 3;
  }
  try {
    let st;
    try { st = await (o.classify ?? id.classify)(paths, { machineId: o.machineId ?? um.userMachineId(s), brokerUid: uid, rootUid: uid }); } catch {
      say({ revoke_failed: "identity" });
      return 1;
    }
    if (st.state === "REVOKED") { say({ revoked: true, already: true }); return 0; }
    if (st.state !== "PAIRED") { say({ revoked: false, nothing: st.state.toLowerCase() }); return 0; }
    let gen;
    try {
      const store = await (o.openStore ?? (async () => (await import("./host-store.mjs")).HostStore.open(join(s, "state"))))();
      try { gen = store.grants.highwater.gen; } finally { await store.close?.(); }
    } catch {
      say({ revoke_failed: "store" });
      return 1;
    }
    const r = await requestRevoke({ origin: st.pin.aud, aud: st.pin.aud, host: st.cert.body.host, key: st.keys.sign, gen, fetch: o.fetch, now: o.now, nonce: o.nonce });
    if (!r.ok) { say({ revoke_failed: r.code }); return 1; }
    try { (o.markRevoked ?? id.markRevoked)(paths); } catch {
      // (the service refuses this pairing now; the local mark is for this host's own start, and the next run sets it)
      say({ revoked: true, already: r.already, local: "unmarked" });
      return 1;
    }
    say({ revoked: true, already: r.already });
    return 0;
  } finally { await lock.release(); }
}
