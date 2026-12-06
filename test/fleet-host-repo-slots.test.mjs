// The host's repository slots (repo-slots.mjs): the home slot keeps the names the host has always used, and the team
// slot shares none of them.
import assert from "node:assert/strict";
import { test } from "node:test";
import { SLOTS, TEAM_SOURCE, slotOf } from "../lib/fleet/host/repo-slots.mjs";
import { DEV_KEY_FILE, SAVE_FILE } from "../lib/fleet/host/user-save.mjs";
import { RESTORE_FILE } from "../lib/fleet/host/user-restore.mjs";

test("the home slot is the host's existing names: nothing about the home changes", () => {
  assert.deepEqual({ ...SLOTS.home }, { name: "home", save: SAVE_FILE, restore: RESTORE_FILE, state: "", devKey: DEV_KEY_FILE, source: null });
});

test("the team slot shares no file, state directory or key with the home's, and saves /sagebrush/team", () => {
  const { home, team } = SLOTS;
  for (const k of ["save", "restore", "devKey"]) assert.notEqual(team[k], home[k], k);
  assert.ok(team.state !== "" && !team.state.includes("/"), "its own directory directly below the state dir");
  assert.equal(team.source, TEAM_SOURCE);
  assert.equal(TEAM_SOURCE, "/sagebrush/team");
  assert.ok(Object.isFrozen(SLOTS) && Object.isFrozen(home) && Object.isFrozen(team));
});

test("slotOf: only the two slots; anything else is refused", () => {
  assert.equal(slotOf("home"), SLOTS.home);
  assert.equal(slotOf("team"), SLOTS.team);
  for (const bad of ["", "Team", "__proto__", "toString", "constructor", "home/..", null, undefined, 1]) {
    assert.throws(() => slotOf(bad), (e) => e.code === "bad_slot", String(bad));
  }
});
