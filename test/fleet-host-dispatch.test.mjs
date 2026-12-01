// The host's stream dispatch matrix (dispatch.mjs; SEC conditions 1-4 and the pairing ruling): closed types, scope from
// the signed record only, kernel/terminal never in agent scope (categorically), host scope needing host_engine and a
// live owner at every engine open, metadata-only audit, and engine-off closing the open engine streams.
import assert from "node:assert/strict";
import { test } from "./host-linux-only.mjs";
import { ENGINE_TYPES, MATRIX, auditLine, closeOnEngineOff, decideOpen } from "../lib/fleet/host/dispatch.mjs";

const on = { hostEngine: () => true, ownerLive: () => true };

test("kernel and terminal: never in agent scope (whatever else holds); in host scope only with host_engine true and a live owner", () => {
  for (const type of ENGINE_TYPES) {
    assert.deepEqual(decideOpen(type, { scope: "agent", agent: "a" }, on), { ok: false, reason: "scope" });
    assert.deepEqual(decideOpen(type, { scope: "host" }, on), { ok: true });
    assert.deepEqual(decideOpen(type, { scope: "host" }, { ...on, hostEngine: () => false }), { ok: false, reason: "engine-off" });
    assert.deepEqual(decideOpen(type, { scope: "host" }, { ...on, hostEngine: () => undefined }), { ok: false, reason: "engine-off" }, "absent is off");
    assert.deepEqual(decideOpen(type, { scope: "host" }, { ...on, ownerLive: () => false }), { ok: false, reason: "not-owner" });
  }
});

test("closed types and scopes: an unknown type, a type outside the session's scope, or an unknown or absent scope is refused", () => {
  for (const t of ["", "Kernel", "shell", "x".repeat(17), 7, null, "__proto__", "constructor"]) assert.equal(decideOpen(t, { scope: "host" }, on).reason, "unknown-type", String(t));
  assert.equal(decideOpen("agents", { scope: "agent", agent: "a" }, on).reason, "scope");
  assert.equal(decideOpen("chat", { scope: "host" }, on).reason, "scope");
  for (const scope of [undefined, "both", "HOST"]) assert.equal(decideOpen("chat", { scope }, on).reason, "scope", String(scope));
  for (const [type, scopes] of Object.entries(MATRIX)) for (const scope of scopes) assert.equal(decideOpen(type, { scope, agent: "a" }, on).ok, true, `${type}/${scope}`);
});

test("the audit line carries metadata only; engine-off closes exactly the open kernel and terminal streams", () => {
  assert.deepEqual(auditLine({ device: "d", host: "h", scope: "host", type: "kernel", outcome: "refuse", reason: "engine-off" }),
    { op: "stream", device: "d", host: "h", scope: "host", type: "kernel", outcome: "refuse", reason: "engine-off" });
  const closed = [];
  const streams = ["kernel", "chat", "terminal", "files"].map((type) => ({ type, close: (why) => closed.push([type, why]) }));
  assert.equal(closeOnEngineOff(streams, true), 0);
  assert.equal(closeOnEngineOff(streams, false), 2);
  assert.deepEqual(closed, [["kernel", "engine-off"], ["terminal", "engine-off"]]);
});
