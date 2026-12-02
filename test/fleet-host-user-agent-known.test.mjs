// Host-scope chat and files may name an agent this host knows (user-mode.mjs agentKnownIn): granted and not retired,
// running or stopped (Codex at e7bf42c: a stopped agent was refused).
import { test } from "node:test";
import assert from "node:assert/strict";
import { agentKnownIn } from "../lib/fleet/host/user-mode.mjs";
import { newId } from "../lib/fleet/index.mjs";

test("granted and not retired is known, stopped or running; retired, ungranted or malformed is not", () => {
  const a = newId(), b = newId(), c = newId();
  const grant = { agents: [{ agent: a }, { agent: b }] };
  const retiredWhy = (x) => (x === b ? "revoked" : null);
  assert.equal(agentKnownIn(a, { grant, retiredWhy }), true, "granted, not retired (whether its runner is active or not)");
  assert.equal(agentKnownIn(b, { grant, retiredWhy }), false, "retired here");
  assert.equal(agentKnownIn(c, { grant, retiredWhy }), false, "not in the grant");
  assert.equal(agentKnownIn(a, { grant: null, retiredWhy }), false, "no grant");
  assert.equal(agentKnownIn("../x", { grant: { agents: [{ agent: "../x" }] }, retiredWhy }), false, "not an id");
});
