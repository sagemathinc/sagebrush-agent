// host.json's terminal_env (user-mode.mjs): a terminal's variables over the host's environment; without it, the
// kernel's (kernel_env), so a GPU machine's CUDA variables reach its shells as well as its kernel.
import assert from "node:assert/strict";
import { test } from "node:test";
import { HOST_JSON_EXTRA, terminalEnvOf } from "../lib/fleet/host/user-mode.mjs";

test("terminal_env, else kernel_env, else none", () => {
  const k = { CUDA_VISIBLE_DEVICES: "0", LD_LIBRARY_PATH: "/usr/local/cuda/lib64" };
  assert.deepEqual(terminalEnvOf({ kernel_env: k }), k, "the kernel's CUDA variables reach the terminal");
  assert.deepEqual(terminalEnvOf({ kernel_env: k, terminal_env: { TERM_ONLY: "1" } }), { TERM_ONLY: "1" }, "terminal_env wins whole");
  for (const cfg of [{}, null, undefined, { kernel_cmd: ["x"] }]) assert.equal(terminalEnvOf(cfg), null);
});

test("terminal_env is validated as kernel_env is", () => {
  assert.deepEqual(HOST_JSON_EXTRA.terminal_env({ A: "1", _B2: "x" }), { A: "1", _B2: "x" });
  assert.ok(Object.isFrozen(HOST_JSON_EXTRA.terminal_env({ A: "1" })));
  for (const bad of [null, [], "x", { "1A": "x" }, { "A-B": "x" }, { A: 1 }, { A: "x\0y" }, { A: "x".repeat(4097) },
    Object.fromEntries(Array.from({ length: 65 }, (_, i) => [`V${i}`, "x"]))]) {
    assert.throws(() => HOST_JSON_EXTRA.terminal_env(bad), undefined, JSON.stringify(bad)?.slice(0, 60));
  }
  // (kernel_env keeps its rules through the shared validator)
  assert.throws(() => HOST_JSON_EXTRA.kernel_env({ "1A": "x" }));
  assert.deepEqual(HOST_JSON_EXTRA.kernel_env({ PATH: "/opt/v/bin" }), { PATH: "/opt/v/bin" });
});
