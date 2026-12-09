// sagebrush-host: the agent host as one binary (design: sagebrush-coord plans/sagebrush-host-design.md).
// Walking skeleton: the existing user-mode host (lib/fleet/host), compiled by Bun into one file. Every command is
// user mode (root mode is being deleted). The binary is also its own terminal helper and its own PTY exec step, so no
// separate bun or script is needed.
import {
  SELF_PTY_EXEC,
  SELF_TERMINAL_HELPER,
} from "../lib/fleet/host/compiled.mjs";

// (in every mode, the PTY's exec step is this binary itself, under its own marker: the terminal now runs in the host
//  process too, not only in the helper)
const { ptyExecCommand } = await import("../lib/fleet/host/pty-linux.mjs");
ptyExecCommand.argv = () => [process.execPath, SELF_PTY_EXEC];

const argv = process.argv.slice(2);
if (argv[0] === SELF_TERMINAL_HELPER) {
  // (the helper reads process.argv.slice(2) as <shell> [args...]: take our marker out first)
  process.argv.splice(2, 1);
  // (imported, not run as a script: import.meta.main is false here, so start it ourselves)
  await (await import("../lib/fleet/host/terminal-helper.mjs")).main();
} else if (argv[0] === SELF_PTY_EXEC) {
  await (await import("../lib/fleet/host/pty-exec.mjs")).main();
} else if (argv[0] === "demo") {
  // (DEMO ONLY: host/demo.ts, a host and a local one-person fleet with no fleet service)
  await (await import("./demo.ts")).demoMain(argv.slice(1));
} else {
  const { runCommand } = await import("../lib/fleet/flush-exit.mjs");
  const { main } = await import("../lib/fleet/host/host-main.mjs");
  await runCommand(main, ["--user", ...argv]);
}
