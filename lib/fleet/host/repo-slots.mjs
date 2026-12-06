// The user-mode host's repositories ("slots"): the home's, which every host has, and the team's (GPU layout C part 2:
// /sagebrush/team, saved to the team repository under control's single-writer lease). Each slot names its own
// handoff files, state, key slot and source, so one slot's credential, key, recorded snapshot or failure never
// reaches another: a missing or wrong team key holds only the team save, never the home's save or restore.
// The home slot's names are the ones the host has always used (user-save.mjs, user-restore.mjs); nothing about the
// home changes. The team slot's key handoff isn't here: how the team key reaches the host is William's Q-B.

import { DEV_KEY_FILE, SAVE_FILE } from "./user-save.mjs";
import { RESTORE_FILE } from "./user-restore.mjs";

/** The team folder, as GPU layout C mounts it (DESIGN.md 5.0): a real directory, never below a home. */
export const TEAM_SOURCE = "/sagebrush/team";

/**
 * A slot: `save` and `restore`, its credential files in the handoff directory (SHM_DIR), read once and deleted; `state`,
 * its directory below the host's state dir ("" for the home: the state dir itself), holding its recorded snapshot,
 * unproven-key marks and engine cache; `devKey`, a DEV host's key file in that directory; `source`, what it saves and
 * restores into (null: the member's home, as the host is told it).
 */
export const SLOTS = Object.freeze({
  home: Object.freeze({ name: "home", save: SAVE_FILE, restore: RESTORE_FILE, state: "", devKey: DEV_KEY_FILE, source: null }),
  team: Object.freeze({ name: "team", save: "team-save.json", restore: "team-restore.json", state: "team", devKey: "team-repo.key", source: TEAM_SOURCE }),
});

/** The slot named `name`, or a throw: there's no slot but these two. */
export function slotOf(name) {
  if (!Object.hasOwn(SLOTS, name)) throw Object.assign(new Error(`no repository slot ${JSON.stringify(name)}`), { code: "bad_slot" });
  return SLOTS[name];
}
