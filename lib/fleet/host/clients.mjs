// The agent clients a host can run, one table for both launchers (the user-mode host's user-clis.mjs and the system
// mode's unit.mjs), and the model id's one pattern (ruling Dec 1 2026, agreed with auth; fleet.schema.json carries the
// same pattern and maxLength, pinned by test/fleet-host-clients.test.mjs).
//
// A model id (the final ruling, confirmed by SEC B): 1 to 128 characters; every "/"- or "."-separated component starts
// with a letter or digit. So never an option, even once a launcher splits provider/model ("-x", "provider/-x", "a.-x"),
// never a path or a path step ("/x", ".x", "a/../b", "a/./b", "a/"), never "//" (so no "scheme://"), never a "+".
// SEC A's carry-forward: "https:evil.example" still matches, and a URL parser would take it for a URL. So a model is
// never URL-parsed, no URL is ever built from it, and it is only ever its own argv element (execFile, no shell).

/** Each client: its CLI binary's name and the flag that names its model. */
export const CLIENTS = Object.freeze({
  claude: Object.freeze({ cli: "claude", modelFlag: "--model" }),
  codex: Object.freeze({ cli: "codex", modelFlag: "-m" }),
  opencode: Object.freeze({ cli: "opencode", modelFlag: "-m" }),
});
export const CLIS = Object.freeze(Object.keys(CLIENTS));

export const MODEL_PATTERN = "^[A-Za-z0-9][A-Za-z0-9_:@-]*([./][A-Za-z0-9][A-Za-z0-9_:@-]*)*$";
export const MODEL_MAX = 128;
const MODEL_RE = new RegExp(MODEL_PATTERN);

/** Whether `m` is a model id (MODEL_PATTERN, 1 to MODEL_MAX characters). */
export const isModel = (m) => typeof m === "string" && m.length >= 1 && m.length <= MODEL_MAX && MODEL_RE.test(m);
