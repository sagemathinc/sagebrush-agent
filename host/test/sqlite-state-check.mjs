// TEST (run with bun: `bun host/test/sqlite-state-check.mjs`): SqliteState keeps DurableState's contract.
import { mkdtempSync, writeFileSync, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openHostDb, SqliteState } from "../../lib/fleet/host/sqlite-state.mjs";

const root = mkdtempSync(join(tmpdir(), "sqlite-state-"));
const lock = { closed: false, held: () => !lock.lost, lost: false };
const check = (state) => {
  if (!state || state.v !== 1 || typeof state.count !== "number")
    throw Object.assign(new Error("shape"), { code: "bad_form" });
};
const code = (work) => {
  try {
    work();
    return "ok";
  } catch (error) {
    return error.code ?? String(error.message);
  }
};
const results = {};

const handle = openHostDb(join(root, "host.db"));
results.db_mode_0600 = (statSync(join(root, "host.db")).mode & 0o777) === 0o600;
// 1. created from initial(), committed, durable across a fresh view
let view = SqliteState.attach(handle, "a", {
  check,
  initial: () => ({ v: 1, count: 0 }),
  lock,
});
view.commit((state) => {
  state.count = 5;
});
results.persisted =
  SqliteState.attach(handle, "a", {
    check,
    initial: () => ({ v: 1, count: 0 }),
    lock,
  }).get().count === 5;
// 2. a candidate that fails the check changes nothing
results.bad_candidate_refused =
  code(() =>
    view.commit((state) => {
      state.count = "x";
    }),
  ) === "bad_form" && view.get().count === 5;
// 3. a change behind this view's back poisons it; reload clears it
handle.write("a", `${JSON.stringify({ v: 1, count: 99 })}\n`);
results.changed_refused =
  code(() =>
    view.commit((state) => {
      state.count = 6;
    }),
  ) === "outcome_unknown";
results.poisoned_get_refused = code(() => view.get()) === "outcome_unknown";
results.reload_clears =
  view.reload().count === 99 &&
  code(() =>
    view.commit((state) => {
      state.count = 100;
    }),
  ) === "ok";
// 4. a legacy file is imported once (checked), then renamed .migrated
const legacy = join(root, "legacy.json");
writeFileSync(legacy, JSON.stringify({ v: 1, count: 42 }));
const imported = SqliteState.attach(handle, "b", {
  check,
  initial: () => ({ v: 1, count: 0 }),
  lock,
  legacyPath: legacy,
});
results.imported =
  imported.get().count === 42 &&
  !existsSync(legacy) &&
  existsSync(`${legacy}.migrated`);
// 5. a lost lock ends the view for good
lock.lost = true;
results.lost_lock_refused =
  code(() =>
    imported.commit((state) => {
      state.count = 1;
    }),
  ) === "outcome_unknown" &&
  code(() => imported.reload()) === "outcome_unknown";
const ok = Object.values(results).every(Boolean);
console.log(JSON.stringify({ ok, ...results }));
process.exit(ok ? 0 : 1);
