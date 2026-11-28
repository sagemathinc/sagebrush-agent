// Hundreds of agents on one host (William, Nov 28 2026: "hundreds of agents ... no tiny limits"): every per-agent bound
// is the host's own agent bound, never a smaller private cap. (The source and lease limits are tested in the services'
// own files.)
//   node --test test/fleet-host-scale.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { FleetError, newId } from "../lib/fleet/index.mjs";
import { HOST_MAX_AGENTS } from "../lib/fleet/host/host-bounds.mjs";
import { MAX_AGENTS as JOURNAL_MAX_AGENTS, newJournal } from "../lib/fleet/host/backup-journal.mjs";
import { MAX_MEMBERS } from "../lib/fleet/host/restore-inputs.mjs";
import { MAX_RESERVATIONS, parseReservations, reservedAmount } from "../lib/fleet/host/advisor.mjs";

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
