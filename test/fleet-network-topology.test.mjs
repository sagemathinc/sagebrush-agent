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
  // (a hub's host and agent are its own fields, each an id: never inherited, never another string)
  const inherited = Object.assign(Object.create({ host: a.host, agent: a.agent }), { x: 1, y: 2 });
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: inherited })]), false, "a hub whose host and agent are inherited");
  assert.equal(pairAllowed(t, a, b, [G({ topology: "star", hub: Object.create(a) })]), false, "a hub with no own fields");
  assert.equal(pairAllowed(t, { host: h1, agent: "x" }, b, [G({ topology: "star", hub: { host: h1, agent: "x" } })]), false, "an agent that isn't an id");
  assert.equal(pairAllowed(t, a, b, [{ tags: [Object.assign(Object.create({ hub: a }), { tag: t, name: "n", topology: "star" })] }]), false, "a hub inherited by the definition");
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

/** The files under `dir` whose names end in `ext`. */
const walk = (dir, ext) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name), ext) : e.name.endsWith(ext) ? [join(dir, e.name)] : []));

/**
 * The tag-membership tests in the library that pair no two agents, each pinned by its file and its exact text (trimmed):
 * a change to one, or a new one, is reported until it is reviewed and listed here, or goes through the rule.
 */
const KNOWN = [
  ["lib/fleet/core/host-message.mjs", `if (t.hub?.host === g.host && !g.agents.some((a) => a.agent === t.hub.agent && a.tags.includes(t.tag))) refuse("bad_form", "a network's hub on this host isn't one of its agents in that network");`],
  ["lib/fleet/host/backup-config.mjs", "const strict = record !== null && record.id === snapshot && Array.isArray(record.tags) && record.tags.includes(STRICT_MARK);"],
  ["lib/fleet/host/backup-run.mjs", "if (!want.every((t) => r.tags.includes(t))) return null;"],
  ["lib/fleet/host/backup-sources.mjs", "const members = live.filter(([, a]) => a.tags.includes(tag)).map(([id]) => id).sort();"],
  ["lib/fleet/host/restore-fill.mjs", `const uids = Object.values(registry.agents).filter((a) => a.state !== "deleted" && a.tags.includes(id)).map((a) => a.uid).sort((x, y) => x - y);`],
  ["lib/fleet/host/restore-inputs.mjs", `members = Object.entries(registry.agents).filter(([, a]) => a.state !== "deleted" && a.tags.includes(id))`],
  ["python/sagebrush_fleet/host_message.py", `tags = g.get("tags") if isinstance(g, dict) else None`],
  ["python/sagebrush_fleet/verify.py", `if p is None or a["client"] != p["client"] or a.get("model") != p.get("model") or (a.get("root") and not p.get("root")) or not sub(a["tags"], p["tags"]) or not sub(a["broker"], p["broker"]):`],
  ["python/sagebrush_fleet/verify.py", `if h is not None and h["host"] == g["host"] and not any(a["agent"] == h["agent"] and t["tag"] in a["tags"] for a in g["agents"]):`],
];

/**
 * Every tag-membership test that doesn't go through the network rule, reported at the line where it ends.
 * - Python: EVERY reference to a grant entry's tags (`["tags"]`, `.get("tags"`), whatever receiver it has (a wrapped
 *   subscript, a call, an alias's source), is one, unless it is the iterable of a plain `for <name> in <name>["tags"]`
 *   (iterating, never a membership test).
 * - JavaScript: every `includes(` called on a tags value: `<x>.tags.includes(`, a destructured `tags.includes(`,
 *   `<x>["tags"].includes(`, each with `?.` too. (A tags value under another name, `const ts = x.tags; ts.includes(t)`,
 *   is outside it: the library has 200-odd references to tags, too many to list, and pairs agents only in
 *   checkAgentRights, whose behaviour the shared fixtures pin.)
 * Each is matched across line breaks. One goes through the rule only in exactly the rule's shape, the membership of a
 * tag variable conjoined at once with the rule's call on that same variable (`tags.includes(t) && pairAllowed(t`,
 * `t in <name>["tags"] and pair_allowed(t`); otherwise it must be one of KNOWN. No grouping and no parsing: nothing
 * written anywhere else, in any syntax (a regex, a string, a comment, another statement on the same line), can clear
 * one.
 */
function census(files, known = KNOWN) {
  const out = [];
  for (const [path, text] of files) {
    const py = path.endsWith(".py");
    // (JavaScript: any access to a tags value's `includes`, however it is then called: `(`, `?.(`, `.call(`, by subscript)
    // (between the tokens, whatever the language lets stand there: whitespace and comments)
    const _ = py ? String.raw`(?:\s|#[^\n]*(?:\n|$))*` : String.raw`(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\n]*(?:\n|$))*`;
    const ref = new RegExp(py ? String.raw`\[${_}["']tags["']${_}\]|\.get\(${_}["']tags["']`
      : String.raw`(?:\btags|\[${_}["']tags["']${_}\])${_}(?:\??\.${_}includes\b|\??\.?${_}\[${_}["'` + "`" + String.raw`]includes["'` + "`" + String.raw`]${_}\])`, "g");
    const lines = text.split("\n");
    for (const m of text.matchAll(ref)) {
      const before = text.slice(0, m.index), after = text.slice(m.index + m[0].length);
      if (py && /\bfor\s+\w+\s+in\s+\w+$/.test(before)) continue; // (iterated, never tested)
      // (the rule's shape: the tag variable tested by a plain call, then at once the rule's call on that same bare
      //  variable as its first argument)
      const [t, u] = py ? [m[0].startsWith("[") ? before.match(/\b(\w+)\s+in\s+\w+$/)?.[1] : undefined, after.match(/^\s+and\s+pair_allowed\(\s*(\w+)\s*,/)?.[1]]
        : m[0].endsWith("includes") ? (after.match(/^\s*\(\s*(\w+)\s*\)\s*&&\s*pairAllowed\(\s*(\w+)\s*,/) ?? []).slice(1) : [];
      if (t !== undefined && t === u) continue;
      const n = before.split("\n").length + m[0].split("\n").length - 1;
      if (known.some(([f, line]) => f === rel(path) && line === lines[n - 1].trim())) continue;
      out.push(`${rel(path)}:${n}`);
    }
  }
  return out;
}

test("the census: every tag-membership test in the library goes through the network rule (pairAllowed, pair_allowed) in its exact shape, or is a listed one that pairs no agents; the rule's callers are exactly checkAgentRights and check_agent_rights", () => {
  // (the library: lib/ and the Python package, not its tests, which call the rule on purpose)
  const files = [...walk(join(REPO, "lib"), ".mjs"), ...walk(join(REPO, "python"), ".py").filter((p) => !rel(p).startsWith("python/tests/"))].map((p) => [p, readFileSync(p, "utf8")]);
  assert.deepEqual(census(files), []);
  // (the callers of the predicate, outside its own definition)
  const callers = files.flatMap(([p, text]) => text.split("\n").flatMap((line) => (/\b(pairAllowed|pair_allowed)\(/.test(line) && !/^\s*(export function|def) /.test(line) ? [rel(p)] : [])));
  assert.deepEqual(callers.sort(), ["lib/fleet/core/host-message.mjs", "python/sagebrush_fleet/host_message.py"]);
  // (the census finds a bare intersection, in either language)
  const js = (src, known) => census([[join(REPO, "lib/x.mjs"), src]], known), py = (src, known) => census([[join(REPO, "python/x.py"), src]], known);
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags.includes(t))) refuse();"), ["lib/x.mjs:1"]);
  assert.deepEqual(py('    if not any(t in to["tags"] for t in frm["tags"]):'), ["python/x.py:1"]);
  // (and the real sites, in the rule's shape, pass: on one line or wrapped)
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags.includes(t) && pairAllowed(t, a, b, [sg, rg]))) refuse();"), []);
  assert.deepEqual(js("  if (!from.tags.some((t) =>\n    to.tags.includes(t) &&\n    pairAllowed(t, a, b, [sg, rg]))) refuse();"), []);
  assert.deepEqual(py('    if not any(t in to["tags"] and pair_allowed(t, a, b, [sg, rg]) for t in frm["tags"]):'), []);
  assert.deepEqual(py('    if not any(\n        t in to["tags"]\n        and pair_allowed(t, a, b, [sg, rg])\n        for t in frm["tags"]):'), []);
  // (a call anywhere but in the rule's shape clears nothing: in a comment, a later statement on the line or after it,
  //  on another tag variable)
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags.includes(t))) refuse(); // pairAllowed(t, a, b)"), ["lib/x.mjs:1"]);
  assert.deepEqual(py('    if not any(t in to["tags"] for t in frm["tags"]):  # pair_allowed(t)'), ["python/x.py:1"]);
  assert.deepEqual(js("  if (to.tags.includes(t)) ok(); pairAllowed(t, a, b, g);"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags.includes(t) && pairAllowed(u, a, b, g))) refuse();"), ["lib/x.mjs:1"]);
  assert.deepEqual(py('    ok = t in to["tags"] and pair_allowed(u, a, b, g)'), ["python/x.py:1"]);
  assert.deepEqual(js("function f() {\n  const ok = pairAllowed(t, a, b, g);\n  if (!from.tags.some((t) =>\n    to.tags.includes(t))) refuse();\n}"), ["lib/x.mjs:4"]);
  assert.deepEqual(py('def f():\n    ok = pair_allowed(t, a, b, g)\n    if not any(\n        t in to["tags"] for t in frm["tags"]):\n        refuse()'), ["python/x.py:4"]);
  // (wrapped across lines, whatever is around it: a regex or a string with a bracket in it changes nothing)
  assert.deepEqual(js("  const r = /[(]/;\n  if (!from.tags.some((t) => to.tags.includes(t))) refuse();\n  pairAllowed(t, a, b, g);"), ["lib/x.mjs:2"]);
  assert.deepEqual(js('  log("(");\n  pairAllowed(t, a, b, g);\n  if (!from.tags.some((t) => to.tags.includes(t))) refuse();'), ["lib/x.mjs:3"]);
  assert.deepEqual(js("  const shared = from.tags\n    .filter((t) => {\n      return to.tags.includes(t);\n    });"), ["lib/x.mjs:3"]);
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags\n    .includes(t))) refuse();"), ["lib/x.mjs:2"]);
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags?.includes(t))) refuse();"), ["lib/x.mjs:1"]);
  assert.deepEqual(py('    if not any(\n        t in to["tags"]\n        for t in frm["tags"]\n    ):\n        refuse()'), ["python/x.py:2"]);
  assert.deepEqual(py('    if not any(t in\n        to["tags"] for t in frm["tags"]): refuse()'), ["python/x.py:2"]);
  assert.deepEqual(py('    if not any(t in to.get("tags", []) for t in frm["tags"]): refuse()'), ["python/x.py:1"]);
  // (Python: every reference to the tags is one, whatever its receiver: a wrapped subscript, a call, an alias's source)
  assert.deepEqual(py('    ok = t in agents[\n        i\n    ]["tags"]'), ["python/x.py:3"]);
  assert.deepEqual(py('    ok = t in agents[i]["tags"] and pair_allowed(t, a, b, g)'), ["python/x.py:1"], "the rule's shape names a plain receiver");
  assert.deepEqual(py('    ok = t in entry(g)["tags"]'), ["python/x.py:1"]);
  assert.deepEqual(py('    ts = to["tags"]\n    ok = t in ts'), ["python/x.py:1"]);
  assert.deepEqual(py('    ok = t in to [\n "tags" ]'), ["python/x.py:2"]);
  // (JavaScript: a destructured tags, or one by subscript)
  assert.deepEqual(js("  const { tags } = to;\n  if (from.tags.some((t) => tags.includes(t))) ok();"), ["lib/x.mjs:2"]);
  assert.deepEqual(js('  if (from.tags.some((t) => to["tags"].includes(t))) ok();'), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (from.tags.some((t) => tags.includes(t) && pairAllowed(t, a, b, g))) ok();"), []);
  // (the rule's call must take the tested tag itself; and any call of a tags value's includes is a test)
  assert.deepEqual(js("  if (from.tags.some((t) => to.tags.includes(t) && pairAllowed(t.slice(1), a, b, g))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(py('    ok = any(t in to["tags"] and pair_allowed(t[1:], a, b, g) for t in frm["tags"])'), ["python/x.py:1"]);
  assert.deepEqual(js("  if (from.tags.some((t) => to.tags.includes?.(t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (from.tags.some((t) => to.tags.includes?.(t) && pairAllowed(t, a, b, g))) ok();"), ["lib/x.mjs:1"], "only the plain call is the rule's shape");
  assert.deepEqual(js("  if (from.tags.some((t) => to.tags.includes.call(to.tags, t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js('  if (from.tags.some((t) => to.tags["includes"](t))) ok();'), ["lib/x.mjs:1"]);
  // (a comment between the tokens hides nothing, in either language)
  assert.deepEqual(js("if (from.tags.some((t) => to.tags /* direct */ .includes(t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("if (from.tags.some((t) => to.tags // direct\n  .includes(t))) ok();"), ["lib/x.mjs:2"]);
  assert.deepEqual(js("if (from.tags.some((t) => to./**/tags/**/?./**/includes?.(t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("if (from.tags.some((t) => to.tags[/* c */ 'includes'](t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(py('    ok = t in to[  # c\n  "tags"]'), ["python/x.py:2"]);
  assert.deepEqual(py('    ok = t in to.get(  # c\n  "tags")'), ["python/x.py:2"]);
  // (iterating is no membership test; a listed line passes only exactly as listed)
  assert.deepEqual(py('    ok = any(x for x in frm["tags"] if t in to["tags"])'), ["python/x.py:1"], "a membership test in a for clause's condition");
  assert.deepEqual(py('    for t in frm["tags"]:\n        x = [u for u in g["tags"]]'), []);
  assert.deepEqual(py('    for x, y in g["tags"]:'), ["python/x.py:1"], "only a plain name's iteration is passed over");
  const line = "if (!want.every((t) => r.tags.includes(t))) return null;";
  assert.deepEqual(js(`  ${line}`, [["lib/x.mjs", line]]), []);
  assert.deepEqual(js(`  ${line.replace("null", "false")}`, [["lib/x.mjs", line]]), ["lib/x.mjs:1"]);
  assert.deepEqual(census([[join(REPO, "lib/y.mjs"), `  ${line}`]], [["lib/x.mjs", line]]), ["lib/y.mjs:1"], "listed for another file");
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
