// A network's topology (a grant tag's "full" or "star", amended Dec 3 2026): who in a network may message whom. The
// shared fixtures (fleet-fixtures.json: grants and host_messages) carry the cases both implementations run; these rows
// add a pair on ONE host (the same grant on both sides: being on the same host grants nothing) and the census: every
// place in the JavaScript library that pairs two agents by their tags goes through pairAllowed, never a bare tag
// intersection (the Python library's census, by its syntax tree, is in python/tests/test_rules.py), and every grant
// verifier enforces the network rules (by its behaviour, the shared fixture rows).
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
 * JavaScript source as tokens, { t: "id" | "str" | "num" | "re" | "p" (punctuation), v, line }: comments dropped; a
 * string, or a template with no substitution, one "str" token of its text; a template's `${...}` lexed as code; a
 * regex literal one token. Whether `/` starts a regex is decided by the token before it, as a parser would (after a
 * value, `)`, `]` or `}` it divides: a misread there only adds tokens, so the census errs toward reporting).
 */
function lex(text) {
  const out = [];
  let i = 0, line = 1;
  const modes = [{ k: "code", depth: 0 }]; // (a template's `${` pushes code, its `}` at depth 0 pops back)
  const prev = () => out.at(-1);
  const KEYWORDS_BEFORE_REGEX = new Set(["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"]);
  const regexMayStart = () => { const p = prev(); return !p || (p.t === "p" && !/^[)\]}]$/.test(p.v)) || (p.t === "id" && KEYWORDS_BEFORE_REGEX.has(p.v)); };
  const template = () => { // (at the opening backtick or a `}` that closes a substitution: up to the next `${` or the closing backtick)
    let v = "", start = line;
    for (i++; i < text.length; i++) {
      const c = text[i];
      if (c === "\\") { v += text.slice(i, i + 2); if (text[i + 1] === "\n") line++; i++; continue; }
      if (c === "\n") line++;
      if (c === "`") { i++; return { v, start, open: false }; }
      if (c === "$" && text[i + 1] === "{") { i += 2; return { v, start, open: true }; }
      v += c;
    }
    return { v, start, open: false };
  };
  while (i < text.length) {
    const c = text[i], mode = modes.at(-1);
    if (c === "\n") { line++; i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (c === "/" && text[i + 1] === "/") { while (i < text.length && text[i] !== "\n") i++; continue; }
    if (c === "/" && text[i + 1] === "*") { const j = text.indexOf("*/", i + 2), end = j < 0 ? text.length : j + 2; line += (text.slice(i, end).match(/\n/g) ?? []).length; i = end; continue; }
    if (c === "'" || c === '"') {
      let v = "", j = i + 1;
      for (; j < text.length && text[j] !== c && text[j] !== "\n"; j++) { if (text[j] === "\\") { v += text[j + 1] ?? ""; j++; } else v += text[j]; }
      out.push({ t: "str", v, line }); i = j + 1; continue;
    }
    if (c === "`") {
      const r = template();
      if (!r.open) out.push({ t: "str", v: r.v, line: r.start });
      else { out.push({ t: "tmpl", v: r.v, line: r.start }); modes.push({ k: "code", depth: 0, tmpl: true }); }
      continue;
    }
    if (c === "}" && mode.tmpl && mode.depth === 0) { i--; modes.pop(); const r = template(); if (r.open) modes.push({ k: "code", depth: 0, tmpl: true }); continue; }
    if (c === "/" && regexMayStart()) {
      let j = i + 1, cls = false;
      for (; j < text.length && text[j] !== "\n"; j++) { if (text[j] === "\\") { j++; continue; } if (text[j] === "[") cls = true; else if (text[j] === "]") cls = false; else if (text[j] === "/" && !cls) break; }
      j++; while (/[a-z]/i.test(text[j] ?? "")) j++;
      out.push({ t: "re", v: text.slice(i, j), line }); i = j; continue;
    }
    const id = /^[A-Za-z_$][\w$]*/.exec(text.slice(i, i + 256));
    if (id) { out.push({ t: "id", v: id[0], line }); i += id[0].length; continue; }
    const num = /^\d[\w.]*/.exec(text.slice(i, i + 64));
    if (num) { out.push({ t: "num", v: num[0], line }); i += num[0].length; continue; }
    const p = /^(\?\.(?!\d)|=>|\.\.\.|[=!]==?|&&|\|\||\?\?|[<>]=?|[-+*%&|^]=?|.)/s.exec(text.slice(i, i + 4))[0];
    if (p === "{") mode.depth++;
    if (p === "}") mode.depth--;
    out.push({ t: "p", v: p, line }); i += p.length;
  }
  return out;
}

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
];

const is = (tok, t, v) => tok?.t === t && (v === undefined || tok.v === v);
/** Whether tokens[i] ends a tags value: `tags` (a property, or a destructured name), or a subscript by the key "tags". */
const tagsAt = (k, i) => (is(k[i], "id", "tags") && !is(k[i + 1], "p", ":")) || (is(k[i], "p", "]") && is(k[i - 1], "str", "tags") && is(k[i - 2], "p", "["));

/**
 * The JavaScript library's tag-membership tests that don't go through the network rule, by token (so no spacing,
 * comment, line break or literal can hide one), each reported at the line of its `includes`:
 * - a tags value (after any closing parentheses) whose `includes` is accessed, by `.`, `?.` or a subscript by the key;
 * - `includes.call` / `includes.apply` whose first argument names a tags value (`Array.prototype.includes.call(...)`).
 * One goes through the rule only in exactly the rule's shape, a plain call `tags.includes(X) && pairAllowed(X, ...` on
 * the same name X; otherwise it must be one of KNOWN. A tags value under another name (`const ts = x.tags`), indexOf,
 * a Set's has and a computed key are outside it (ruled; the shared fixtures pin the behaviour itself).
 */
function census(files, known = KNOWN) {
  const out = [];
  for (const [path, text] of files) {
    const k = lex(text), lines = text.split("\n"), seen = new Set(); // (one report per includes, whichever rule finds it)
    const report = (tok) => {
      if (seen.has(tok)) return;
      seen.add(tok);
      if (!known.some(([f, l]) => f === rel(path) && l === lines[tok.line - 1].trim())) out.push(`${rel(path)}:${tok.line}`);
    };
    for (let i = 0; i < k.length; i++) {
      if (tagsAt(k, i)) {
        let j = i + 1;
        while (is(k[j], "p", ")")) j++;
        const plain = is(k[j], "p", ".") && is(k[j + 1], "id", "includes");
        const any = plain || (is(k[j], "p", "?.") && is(k[j + 1], "id", "includes"))
          || ((is(k[j], "p", "[") || (is(k[j], "p", "?.") && is(k[j + 1], "p", "["))) && k.slice(j, j + 4).some((x) => is(x, "str", "includes")));
        if (!any) continue;
        const at = k.slice(j, j + 4).find((x) => x.v === "includes");
        // (the rule's shape: `.includes ( X ) && pairAllowed ( X ,`)
        const x = k[j + 3];
        const ruled = plain && is(k[j + 2], "p", "(") && is(x, "id") && is(k[j + 4], "p", ")") && is(k[j + 5], "p", "&&")
          && is(k[j + 6], "id", "pairAllowed") && is(k[j + 7], "p", "(") && is(k[j + 8], "id", x.v) && is(k[j + 9], "p", ",");
        if (!ruled) report(at);
      }
      // (includes.call / includes.apply on a tags value)
      if ((is(k[i], "id", "includes") || is(k[i], "str", "includes")) && /^(call|apply)$/.test(k[i + (is(k[i + 1], "p", "]") ? 3 : 2)]?.v ?? "")) {
        let j = i + (is(k[i + 1], "p", "]") ? 4 : 3), depth = 0;
        if (!is(k[j], "p", "(")) continue;
        for (j++; j < k.length; j++) {
          if (/^[([{]$/.test(k[j].v) && k[j].t === "p") depth++;
          else if (/^[)\]}]$/.test(k[j].v) && k[j].t === "p") { if (depth-- === 0) break; }
          else if (depth === 0 && is(k[j], "p", ",")) break;
          if (tagsAt(k, j)) { report(k[i]); break; }
        }
      }
    }
  }
  return out;
}

/**
 * Every reference to pairAllowed in the JavaScript library, as `file:what`: its definition ("definition"), an export or
 * import list ("list"; renamed there, `pairAllowed as p` or `x as pairAllowed`, it is "alias"), or a call, named by the innermost named function around it (`function NAME (...) {`); anything
 * else (a reference that isn't a call: an alias) is "reference@<function>". By token, so no spacing, comment or line
 * break before the `(` hides a call.
 */
function callers(files) {
  const out = [];
  for (const [path, text] of files) {
    const k = lex(text), fns = []; // (fns: [name, brace depth at its body])
    let depth = 0, pendingName = null, list = 0;
    for (let i = 0; i < k.length; i++) {
      const tok = k[i];
      if (is(tok, "id", "function") && is(k[i + 1], "id")) pendingName = k[i + 1].v;
      if (is(tok, "p", "{")) {
        depth++;
        if (pendingName !== null) { fns.push([pendingName, depth]); pendingName = null; }
        if ((is(k[i - 1], "id", "export") || is(k[i - 1], "id", "import")) && list === 0) list = depth;
      }
      if (is(tok, "p", "}")) {
        if (list === depth) list = 0;
        while (fns.length && fns.at(-1)[1] === depth) fns.pop();
        depth--;
      }
      // (a parameter list's defaults may hold braces of their own: the name waits for the body's `{` after the `)`)
      if (!is(tok, "id", "pairAllowed")) continue;
      if (is(k[i - 1], "id", "function")) { out.push(`${rel(path)}:definition`); continue; }
      if (list) { out.push(`${rel(path)}:${is(k[i + 1], "id", "as") || is(k[i - 1], "id", "as") ? "alias" : "list"}`); continue; }
      const where = fns.at(-1)?.[0] ?? "<top>";
      out.push(`${rel(path)}:${is(k[i + 1], "p", "(") ? "" : "reference@"}${where}`);
    }
  }
  return out;
}

test("the census: every tag-membership test in the JavaScript library goes through the network rule (pairAllowed) in its exact shape, or is a listed one that pairs no agents; the rule is referenced only by its definition, export lists and one call in checkAgentRights. (The Python library's census, by its own syntax tree, is in python/tests/test_rules.py.)", () => {
  const files = walk(join(REPO, "lib"), ".mjs").map((p) => [p, readFileSync(p, "utf8")]);
  assert.deepEqual(census(files), []);
  assert.deepEqual(callers(files).sort(), ["lib/fleet/core/host-message.mjs:checkAgentRights", "lib/fleet/core/host-message.mjs:definition", "lib/fleet/core/index.mjs:list", "lib/fleet/index.mjs:list"]);
  const js = (src, known) => census([[join(REPO, "lib/x.mjs"), src]], known);
  const calls = (src) => callers([[join(REPO, "lib/x.mjs"), src]]);
  // (a bare intersection is found; the real site, in the rule's shape, passes, on one line or wrapped)
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags.includes(t))) refuse();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags.includes(t) && pairAllowed(t, a, b, [sg, rg]))) refuse();"), []);
  assert.deepEqual(js("  if (!from.tags.some((t) =>\n    to.tags.includes(t) &&\n    pairAllowed(t, a, b, [sg, rg]))) refuse();"), []);
  // (a call anywhere but in the rule's shape clears nothing)
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags.includes(t))) refuse(); // pairAllowed(t, a, b)"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (to.tags.includes(t)) ok(); pairAllowed(t, a, b, g);"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags.includes(t) && pairAllowed(u, a, b, g))) refuse();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (from.tags.some((t) => to.tags.includes(t) && pairAllowed(t.slice(1), a, b, g))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("function f() {\n  const ok = pairAllowed(t, a, b, g);\n  if (!from.tags.some((t) =>\n    to.tags.includes(t))) refuse();\n}"), ["lib/x.mjs:4"]);
  // (no literal, comment or line break hides one)
  assert.deepEqual(js("  const r = /[(]/;\n  if (!from.tags.some((t) => to.tags.includes(t))) refuse();\n  pairAllowed(t, a, b, g);"), ["lib/x.mjs:2"]);
  assert.deepEqual(js('  log("(");\n  pairAllowed(t, a, b, g);\n  if (!from.tags.some((t) => to.tags.includes(t))) refuse();'), ["lib/x.mjs:3"]);
  assert.deepEqual(js("  const re = /a/g, s = `${x}`;\n  if (from.tags.some((t) => to.tags.includes(t))) ok();"), ["lib/x.mjs:2"]);
  assert.deepEqual(js("  const s = `${from.tags.some((t) => to.tags.includes(t))}`;"), ["lib/x.mjs:1"], "inside a template's substitution");
  assert.deepEqual(js("  const shared = from.tags\n    .filter((t) => {\n      return to.tags.includes(t);\n    });"), ["lib/x.mjs:3"]);
  assert.deepEqual(js("  if (!from.tags.some((t) => to.tags\n    .includes(t))) refuse();"), ["lib/x.mjs:2"]);
  assert.deepEqual(js("if (from.tags.some((t) => to.tags /* direct */ .includes(t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("if (from.tags.some((t) => to.tags // direct\n  .includes(t))) ok();"), ["lib/x.mjs:2"]);
  assert.deepEqual(js("if (from.tags.some((t) => to./**/tags/**/?./**/includes?.(t))) ok();"), ["lib/x.mjs:1"]);
  // (every way of reaching a tags value's includes, and every way of writing the tags key)
  assert.deepEqual(js("  if (from.tags.some((t) => to.tags?.includes(t))) refuse();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (from.tags.some((t) => to.tags.includes?.(t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (from.tags.some((t) => to.tags.includes?.(t) && pairAllowed(t, a, b, g))) ok();"), ["lib/x.mjs:1"], "only the plain call is the rule's shape");
  assert.deepEqual(js("  if (from.tags.some((t) => to.tags.includes.call(to.tags, t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js('  if (from.tags.some((t) => to.tags["includes"](t))) ok();'), ["lib/x.mjs:1"]);
  assert.deepEqual(js("if (from.tags.some((t) => to.tags[/* c */ 'includes'](t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js('  if (from.tags.some((t) => to["tags"].includes(t))) ok();'), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (from.tags.some((t) => to[`tags`].includes(t))) ok();"), ["lib/x.mjs:1"], "a template key");
  assert.deepEqual(js("  if (from.tags.some((t) => (to.tags).includes(t))) ok();"), ["lib/x.mjs:1"], "a parenthesized receiver");
  assert.deepEqual(js("  if (from.tags.some((t) => ((to).tags).includes(t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  if (from.tags.some((t) => Array.prototype.includes.call(to.tags, t))) ok();"), ["lib/x.mjs:1"]);
  assert.deepEqual(js('  if (from.tags.some((t) => Array.prototype["includes"].apply(to["tags"], [t]))) ok();'), ["lib/x.mjs:1"]);
  assert.deepEqual(js("  const { tags } = to;\n  if (from.tags.some((t) => tags.includes(t))) ok();"), ["lib/x.mjs:2"]);
  assert.deepEqual(js("  if (from.tags.some((t) => tags.includes(t) && pairAllowed(t, a, b, g))) ok();"), []);
  assert.deepEqual(js("  const o = { tags: [] }; const s = 'x.tags.includes(t)';"), [], "a key named tags, and text in a string, are no test");
  // (a listed line passes only exactly as listed, and only in its file)
  const line = "if (!want.every((t) => r.tags.includes(t))) return null;";
  assert.deepEqual(js(`  ${line}`, [["lib/x.mjs", line]]), []);
  assert.deepEqual(js(`  ${line.replace("null", "false")}`, [["lib/x.mjs", line]]), ["lib/x.mjs:1"]);
  assert.deepEqual(census([[join(REPO, "lib/y.mjs"), `  ${line}`]], [["lib/x.mjs", line]]), ["lib/y.mjs:1"], "listed for another file");
  // (the callers: by token and by enclosing function)
  const site = (call) => `export function checkAgentRights(m, ctx, sg = ctx.senderGrant, rg = ctx.recipientGrant) {\n  if (!from.tags.some((t) => ${call})) refuse();\n}`;
  assert.deepEqual(calls(site("to.tags.includes(t) && pairAllowed(t, a, b, g)")), ["lib/x.mjs:checkAgentRights"]);
  for (const call of ["pairAllowed (t, a)", "pairAllowed/* c */(t, a)", "pairAllowed\n  (t, a)"]) assert.deepEqual(calls(site(call)), ["lib/x.mjs:checkAgentRights"], call);
  assert.deepEqual(calls(`${site("ok")}\nfunction other() { return pairAllowed (t, a); }`), ["lib/x.mjs:other"], "a call moved to another function");
  assert.deepEqual(calls("function f() { const p = pairAllowed; return p(t, a); }"), ["lib/x.mjs:reference@f"], "an alias");
  assert.deepEqual(calls("const x = pairAllowed(t, a);"), ["lib/x.mjs:<top>"]);
  assert.deepEqual(calls("export { a, pairAllowed } from './h.mjs';\nexport function pairAllowed(t) {}"), ["lib/x.mjs:list", "lib/x.mjs:definition"]);
  // (renamed in an import or export list: an alias, whatever it is then called as)
  assert.deepEqual(calls('import { pairAllowed as p } from "./host-message.mjs";\nfunction other() { return p(t, a, b, g); }'), ["lib/x.mjs:alias"]);
  assert.deepEqual(calls('import { other as pairAllowed } from "./o.mjs";'), ["lib/x.mjs:alias"]);
  assert.deepEqual(calls('export { pairAllowed as allowed } from "./host-message.mjs";'), ["lib/x.mjs:alias"]);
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
