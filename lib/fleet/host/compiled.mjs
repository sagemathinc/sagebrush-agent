// Whether this code runs inside the compiled single binary (sagebrush-host, host/main.ts: `bun build --compile`), where
// modules live in Bun's embedded file system and there is no separate script to start: the binary re-invokes itself.
export const COMPILED = typeof globalThis.Bun !== "undefined" && import.meta.url.includes("/$bunfs/");
/** host/main.ts's first argument that makes the binary its own terminal helper (terminal-helper.mjs). */
export const SELF_TERMINAL_HELPER = "__sb-terminal-helper";
/** host/main.ts's first argument that makes the binary the PTY's exec step (pty-exec.mjs). */
export const SELF_PTY_EXEC = "__sb-pty-exec";
