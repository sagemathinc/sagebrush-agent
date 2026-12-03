// A network's topology (a grant tag's "full" or "star", amended Dec 3 2026): who in a network may message whom. The
// shared fixtures (fleet-fixtures.json: grants and host_messages) carry the cases both implementations run; these rows
// add a pair on ONE host (the same grant on both sides: being on the same host grants nothing) and the census: every
// place that pairs two agents by their tags goes through pairAllowed (pair_allowed in Python), never a bare tag
// intersection, and every grant verifier enforces the network rules (by its behaviour, the shared fixture rows).
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { checkAgentMessage, checkAgentRights, newId, pairAllowed, replayChain, verifyHostCert, verifyHostMessage } from "../lib/fleet/index.mjs";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const NOW = Date.now();
const HOST = newId();

/** One host's grant body: its networks and agents ({ agent, tags }), every one with the messages right. */
const grantOf = (nets, agents, host = HOST) => ({ host, not_before_ms: NOW - 1000, not_after_ms: NOW + 3_600_000, tags: nets.map((t) => ({ name: "n", ...t })), agents: agents.map((a) => ({ broker: ["messages"], ...a })) });
const rights = (g, from, to, g2 = g) => {
  try { checkAgentRights({ from_agent: from, to_agent: to }, { senderGrant: g, recipientGrant: g2, now: NOW, sentInWindow: () => 0, active: () => true }); return "ok"; } catch (e) { return e.code; }
};

test("a star on one host: two spokes refused, a spoke to the hub and the hub to a spoke admitted; a full network (said or by default) admits every pair; another network the pair shares still admits them", () => {
  const net = newId(), other = newId(), hub = newId(), s1 = newId(), s2 = newId();
  const members = [{ agent: hub, tags: [net] }, { agent: s1, tags: [net] }, { agent: s2, tags: [net] }];
  const star = grantOf([{ tag: net, topology: "star", hub: { host: HOST, agent: hub } }], members);
  assert.equal(rights(star, s1, s2), "not_granted", "spoke to spoke");
  assert.equal(rights(star, s2, s1), "not_granted", "spoke to spoke, the other way");
  assert.equal(rights(star, s1, hub), "ok", "a spoke to the hub");
  assert.equal(rights(star, hub, s2), "ok", "the hub to a spoke");
  for (const def of [{ tag: net }, { tag: net, topology: "full" }]) {
    const full = grantOf([def], members);
    assert.equal(rights(full, s1, s2), "ok", JSON.stringify(def));
  }
  // (two spokes of a star that also share a full network: that network admits them)
  const both = grantOf([{ tag: net, topology: "star", hub: { host: HOST, agent: hub } }, { tag: other }], [{ agent: s1, tags: [net, other] }, { agent: s2, tags: [net, other] }]);
  assert.equal(rights(both, s1, s2), "ok");
  // (the hub on another host: spokes here are still refused; this host's agent with the hub's id is a spoke too)
  const away = grantOf([{ tag: net, topology: "star", hub: { host: newId(), agent: hub } }], members);
  assert.equal(rights(away, s1, s2), "not_granted");
  assert.equal(rights(away, hub, s1), "not_granted", "the hub's agent id on another host never stands in for it");
});

test("pairAllowed: a side is the hub by host AND agent; every grant must list the network and define it alike (topology, hub host, hub agent); a disagreement or a topology it doesn't know admits nothing", () => {
  const t = newId(), h1 = newId(), h2 = newId(), a = { host: h1, agent: newId() }, b = { host: h2, agent: newId() };
  const G = (def) => ({ tags: def ? [{ tag: t, name: "n", ...def }] : [] });
  assert.equal(pairAllowed(t, a, b, [G({}), G({ topology: "full" })]), true, "full by default and full by name agree");
  assert.equal(pairAllowed(t, a, b, [G({}), G({ topology: "star", hub: a })]), false, "a topology mismatch");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: a }), G({ topology: "star", hub: b })]), false, "two hubs");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: a }), G({ topology: "star", hub: { host: h2, agent: a.agent } })]), false, "a hub-host mismatch");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: a }), G({ topology: "star", hub: { host: h1, agent: b.agent } })]), false, "a hub-agent mismatch");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: a }), G({ topology: "star", hub: a })]), true);
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: b }), G({ topology: "star", hub: b })]), true, "to the hub");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: { host: h2, agent: a.agent } })]), false, "the sender's agent id on another host");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: a }), G(null)]), false, "one grant doesn't list it");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "ring", hub: a })]), false, "an unknown topology");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star" })]), false, "a star without a hub");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: a.agent })]), false, "a bare agent id as hub");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: { ...a, role: "master" } })]), false, "a hub with another key");
  assert.equal(pairAllowed(t, a, b, [G({ hub: a })]), false, "a full network naming a hub");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: a }), G({ hub: a })]), false, "a topology mismatch naming the same hub");
  assert.equal(pairAllowed(t, a, b, []), false, "no grant");
  // (a grant listing the network twice is ambiguous, whichever entry comes first)
  const twice = (x, y) => ({ tags: [{ tag: t, name: "n", ...x }, { tag: t, name: "n", ...y }] });
  assert.equal(pairAllowed(t, a, b, [twice({}, { topology: "star", hub: { host: newId(), agent: newId() } }), G({})]), false, "full first");
  assert.equal(pairAllowed(t, a, b, [twice({ topology: "star", hub: { host: newId(), agent: newId() } }, {}), G({})]), false, "star first");
  assert.equal(pairAllowed(t, a, b, [twice({}, {}), G({})]), false, "even two identical entries");
});

// ---- the census ------------------------------------------------------------------------------------------------------

/** A path relative to the repository, with `/` on every platform. */
const rel = (p) => relative(REPO, p).split(sep).join("/");

/**
 * Source text without its comments (block and line comments in JS, `#` comments in Python), for a census that must see
 * live calls only. Simple on purpose: the bodies it reads have no comment markers inside string literals.
 */
const walk = (dir, ext) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name), ext) : e.name.endsWith(ext) ? [join(dir, e.name)] : []));

/**
 * The file's logical lines, [first line number, live text]: a physical line cut at its first comment marker (cutting at
 * one inside a string can only hide a call, never invent one, so the census errs toward reporting), then joined with the
 * next while a bracket it opened is still open (Python's ( [ {, JavaScript's ( [: never a block's braces, so a function
 * body stays its own lines), or while the next line continues it (leading . && || ? and or) or it ends in a \ or an
 * operator. Brackets inside a one-line string literal don't count. A census of the library's own code, not a parser.
 */
function logical(text, py) {
  const out = [];
  let cur = null, depth = 0;
  text.split("\n").forEach((line, i) => {
    const live = py ? line.split("#")[0] : line.split("//")[0].split("/*")[0];
    const goesOn = cur !== null && (depth > 0 || /^\s*(\.|&&|\|\||\?|and\b|or\b)/.test(live) || /(\\|&&|\|\||=>|\band|\bor|[=+?])\s*$/.test(cur.text));
    if (goesOn) cur.text += ` ${live}`;
    else { cur = { line: i + 1, text: live }; out.push(cur); depth = 0; }
    for (const ch of live.replace(/(["'`])(?:\\.|(?!\1).)*\1/g, "")) depth = Math.max(0, depth + ((py ? "([{" : "([").includes(ch) ? 1 : (py ? ")]}" : ")]").includes(ch) ? -1 : 0));
  });
  return out.map((l) => [l.line, l.text.replace(/\s+/g, " ")]);
}

/**
 * The logical lines that pair two agents by tag without the network rule: JS testing one `.tags` against another's
 * (some/every/filter/find with includes), or Python testing one agent's tag `in` another's `["tags"]` (not a `for` over
 * them), that don't call pairAllowed / pair_allowed. Reported at the logical line's first physical line.
 */
function census(files) {
  const out = [];
  for (const [path, text] of files) {
    const py = path.endsWith(".py");
    for (const [n, live] of logical(text, py)) {
      const pairs = py ? (live.match(/\[["']tags["']\]/g) ?? []).length >= 2 && /(?<!for\s)\b\w+\s+in\s+\w+\[["']tags["']\]/.test(live)
        : /\.tags\s*\.\s*(some|every|filter|find)\(/.test(live) && /\.tags\s*\.\s*includes\(/.test(live);
      if (pairs && !(py ? /\bpair_allowed\(/ : /\bpairAllowed\(/).test(live)) out.push(`${rel(path)}:${n}`);
    }
  }
  return out;
}

test("the census: every place that pairs two agents by their tags goes through the network rule (pairAllowed, pair_allowed); its callers are exactly checkAgentRights and check_agent_rights", () => {
  // (the library: lib/ and the Python package, not its tests, which call the rule on purpose)
  const files = [...walk(join(REPO, "lib"), ".mjs"), ...walk(join(REPO, "python"), ".py").filter((p) => !rel(p).startsWith("python/tests/"))].map((p) => [p, readFileSync(p, "utf8")]);
  assert.deepEqual(census(files), []);
  // (the callers of the predicate, outside its own definition)
  const callers = files.flatMap(([p, text]) => text.split("\n").flatMap((line) => (/\b(pairAllowed|pair_allowed)\(/.test(line) && !/^\s*(export function|def) /.test(line) ? [rel(p)] : [])));
  assert.deepEqual(callers.sort(), ["lib/fleet/core/host-message.mjs", "python/sagebrush_fleet/host_message.py"]);
  // (the census finds a bare intersection, in either language)
  assert.deepEqual(census([[join(REPO, "lib/x.mjs"), "  if (!from.tags.some((t) => to.tags.includes(t))) refuse();"]]), ["lib/x.mjs:1"]);
  assert.deepEqual(census([[join(REPO, "python/x.py"), '    if not any(t in to["tags"] for t in frm["tags"]):']]), ["python/x.py:1"]);
  // (and the real sites, which call the rule, pass)
  assert.deepEqual(census([[join(REPO, "lib/x.mjs"), "  if (!from.tags.some((t) => to.tags.includes(t) && pairAllowed(t, a, b, [sg, rg]))) refuse();"]]), []);
  // (a call written only in a comment is none)
  assert.deepEqual(census([[join(REPO, "lib/x.mjs"), "  if (!from.tags.some((t) => to.tags.includes(t))) refuse(); // pairAllowed(t, a, b)"]]), ["lib/x.mjs:1"]);
  assert.deepEqual(census([[join(REPO, "python/x.py"), '    if not any(t in to["tags"] for t in frm["tags"]):  # pair_allowed(t)']]), ["python/x.py:1"]);
  // (an intersection wrapped across lines is one: in either language, with the rule's call or without it)
  const js = (src) => census([[join(REPO, "lib/x.mjs"), src]]), py = (src) => census([[join(REPO, "python/x.py"), src]]);
  assert.deepEqual(js("function f() {\n  if (!from.tags.some((t) =>\n    to.tags.includes(t))) refuse();\n}"), ["lib/x.mjs:2"]);
  assert.deepEqual(js("  const shared = from.tags\n    .filter((t) => {\n      return to.tags.includes(t);\n    });"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags\n    .includes(t))) refuse();"), ["lib/x.mjs:1"]);
  assert.deepEqual(py('    if not any(\n        t in to["tags"]\n        for t in frm["tags"]\n    ):\n        refuse()'), ["python/x.py:1"]);
  assert.deepEqual(py('    if not any(t in to["tags"] \\\n        for t in frm["tags"]): refuse()'), ["python/x.py:1"]);
  assert.deepEqual(js("  if (!from.tags.some((t) =>\n    to.tags.includes(t) &&\n    pairAllowed(t, a, b, [sg, rg]))) refuse();"), []);
  assert.deepEqual(py('    if not any(\n        t in to["tags"] and pair_allowed(t, a, b, [sg, rg])\n        for t in frm["tags"]\n    ):'), []);
  // (a call in a neighbouring statement, or elsewhere in the same function, clears nothing)
  assert.deepEqual(js("function f() {\n  const ok = pairAllowed(t, a, b, g);\n  if (!from.tags.some((t) =>\n    to.tags.includes(t))) refuse();\n}"), ["lib/x.mjs:3"]);
  assert.deepEqual(py('def f():\n    ok = pair_allowed(t, a, b, g)\n    if not any(\n        t in to["tags"] for t in frm["tags"]):\n        refuse()'), ["python/x.py:3"]);
  // (a bracket inside a string doesn't hold a line open)
  assert.deepEqual(js('  log("(");\n  pairAllowed(t, a, b, g);\n  if (!from.tags.some((t) => to.tags.includes(t))) refuse();'), ["lib/x.mjs:3"]);
});

test("checkAgentMessage calls the receiver's callbacks on the receiver's own ctx: a prototype method, and an own method reading its { gen, digest, body } grant through `this`", async () => {
  const F = JSON.parse(readFileSync(join(REPO, "test/fixtures/fleet-fixtures.json"), "utf8")), M = F.host_messages;
  const enc = (s) => new TextEncoder().encode(s), base = { aud: F.aud, fleet: F.ids.fleet };
  const chain = await replayChain(M.chain.map(enc), base);
  const cert = await verifyHostCert(enc(M.host_cert), { ...base, chain });
  const { body } = await verifyHostMessage(enc(M.cases.find((c) => c.name === "a message").bytes), { ...base, cert, hostRevoked: () => false });
  const fields = () => ({ host: M.host, channel: M.channel, chain, senderGrant: M.grants.sender, recipientGrant: M.grants.recipient, now: F.now_ms });
  function active(agent) { return this.recipientGrant.body.agents.some((a) => a.agent === agent); }
  class Ctx { constructor() { Object.assign(this, fields()); } seen() { return false; } sentInWindow() { return 0; } }
  Ctx.prototype.active = active;
  const deliver = { deliver: true, op: "message.send" };
  assert.deepEqual(checkAgentMessage(body, new Ctx()), deliver, "prototype methods");
  assert.deepEqual(checkAgentMessage(body, { ...fields(), seen: () => false, sentInWindow: () => 0, active }), deliver, "an own method reading this");
});

test("the census: every grant verifier enforces the network rules (checkNetworks, check_networks), so none can admit what another refuses", () => {
  // (by what each verifier DOES, not by reading its source: every form that only the network rules refuse is a shared
  //  fixture case expected bad_form, which core's verifyGrant (fleet-fixtures.test.mjs) and Python's verify_grant
  //  (python/tests/test_fixtures.py) both run; the host's verifyGrant refuses the same forms in fleet-host-grant.test.mjs)
  const fixtures = JSON.parse(readFileSync(join(REPO, "test/fixtures/fleet-fixtures.json"), "utf8"));
  const byName = new Map(fixtures.objects.grants.map((c) => [c.name, c]));
  for (const name of ["a star network without a hub", "a full network with a hub", "a hub without a topology",
    "a star whose hub names this host and an agent this grant doesn't have", "a star whose hub on this host isn't in that network"]) {
    assert.equal(byName.get(name)?.expect, "bad_form", name);
  }
  // (and there are exactly these three grant verifiers: a new one must join the rows above)
  const files = [...walk(join(REPO, "lib"), ".mjs"), ...walk(join(REPO, "python"), ".py")];
  const defs = files.flatMap((p) => (readFileSync(p, "utf8").match(/(export (async )?function verifyGrant\(|def verify_grant\()/g) ?? []).map(() => rel(p)));
  assert.deepEqual(defs.sort(), ["lib/fleet/core/verify.mjs", "lib/fleet/host/grant.mjs", "python/sagebrush_fleet/verify.py"]);
});
