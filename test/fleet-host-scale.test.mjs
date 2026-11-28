// Hundreds of agents on one host (William, Nov 28 2026: "hundreds of agents ... no tiny limits"): every per-agent bound
// is the host's own agent bound, never a smaller private cap, and the pre-authentication source limits leave room for
// many hosts behind one address.
//   node --test test/fleet-host-scale.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { FleetError, newId } from "../lib/fleet/index.mjs";
import { HOST_MAX_AGENTS } from "../lib/fleet/host/host-bounds.mjs";
import { MAX_AGENTS as JOURNAL_MAX_AGENTS, newJournal } from "../lib/fleet/host/backup-journal.mjs";
import { MAX_MEMBERS } from "../lib/fleet/host/restore-inputs.mjs";
import { MAX_RESERVATIONS, parseReservations, reservedAmount } from "../lib/fleet/host/advisor.mjs";
import { LEASE_RATE_HOST, LEASE_RATE_SOURCE } from "../lib/fleet/core/lease-service.mjs";
import { CHAIN_RATE_HOST, CHAIN_RATE_SOURCE } from "../lib/fleet/core/chain-service.mjs";
import { GRANT_RATE_HOST, GRANT_RATE_SOURCE } from "../lib/fleet/core/grant-service.mjs";

const RUN = "20261128T200000Z-abcdefgh";
const ids = (n) => Array.from({ length: n }, () => newId());

test("one bound: the journal, the restore input and the advisor all use the host's agent bound", () => {
  assert.equal(HOST_MAX_AGENTS, 4096);
  assert.equal(JOURNAL_MAX_AGENTS, HOST_MAX_AGENTS);
  assert.equal(MAX_MEMBERS, HOST_MAX_AGENTS);
  assert.equal(MAX_RESERVATIONS, HOST_MAX_AGENTS);
});

test("a backup run names 300 agents, and the host's full 4,096; 4,097 is refused", () => {
  assert.equal(newJournal(RUN, ids(300)).agents.length, 300);
  assert.equal(newJournal(RUN, ids(HOST_MAX_AGENTS)).agents.length, HOST_MAX_AGENTS);
  assert.throws(() => newJournal(RUN, ids(HOST_MAX_AGENTS + 1)), (e) => e instanceof FleetError && e.code === "bad_form");
});

test("300 running turns on one profile: every reservation is kept and counted (none dropped)", () => {
  const now = 1_800_000_000_000;
  const stored = {};
  for (let i = 0; i < 300; i++) stored[i.toString(16).padStart(4, "0")] = { amount: 0.25, expires: now + 60_000 + i };
  const r = parseReservations(stored, now);
  assert.equal(Object.keys(r).length, 300);
  assert.equal(reservedAmount(r), 75); // 300 x 0.25, exact in binary
  // the host's full bound is kept too; the cap only drops what no host could hold
  const full = {};
  for (let i = 0; i < HOST_MAX_AGENTS + 10; i++) full[i.toString(16).padStart(4, "0")] = { amount: 0.25, expires: now + 60_000 + i };
  assert.equal(Object.keys(parseReservations(full, now)).length, HOST_MAX_AGENTS);
});

test("source limits leave room for hundreds of hosts behind one address, far above each host's own limit", () => {
  for (const [src, host] of [[LEASE_RATE_SOURCE, LEASE_RATE_HOST], [CHAIN_RATE_SOURCE, CHAIN_RATE_HOST], [GRANT_RATE_SOURCE, GRANT_RATE_HOST]]) {
    assert.equal(src.windowMs, host.windowMs);
    // 250 hosts at their own full per-host rate fit under one address's limit
    assert.ok(src.limit >= 250 * host.limit, `source ${src.limit} >= 250 x host ${host.limit}`);
  }
});
