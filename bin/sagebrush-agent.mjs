#!/usr/bin/env node
// sagebrush-agent: the chat agent (bin/sagebrush-agent-chat.mjs; its usage is there), or, as `sagebrush-agent host run |
// reset-identity`, the host daemon's root commands (lib/fleet/host/host-main.mjs), or, as `sagebrush-agent fleet
// dev-init | dev-add-device`, the DEV / M0 identity fixture for a host reached with no server (lib/fleet/dev-init.mjs).
//
// This file's static graph is node-check alone: each mode is loaded only once it is chosen, so host mode, run as root,
// loads none of the chat agent's modules (its server, Claude, WebSocket, notebooks or tasks) and runs none of their
// initializers.

import "../lib/node-check.mjs"; // (first: an old Node.js is said before anything else loads)

// (exit only once stdout and stderr are flushed: a machine reading our JSON lines through a slow pipe gets all of them)
if (process.argv[2] === "host") await (await import("../lib/fleet/flush-exit.mjs")).flushAndExit(await (await import("../lib/fleet/host/host-main.mjs")).main(process.argv.slice(3)));
else if (process.argv[2] === "fleet") await (await import("../lib/fleet/flush-exit.mjs")).flushAndExit(await (await import("../lib/fleet/dev-init.mjs")).main(process.argv.slice(3)));
else await import("./sagebrush-agent-chat.mjs");
