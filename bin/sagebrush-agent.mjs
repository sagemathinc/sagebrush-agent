#!/usr/bin/env node
// sagebrush-agent: the chat agent (bin/sagebrush-agent-chat.mjs; its usage is there), or, as `sagebrush-agent host run |
// reset-identity`, the host daemon's root commands (lib/fleet/host/host-main.mjs), as `sagebrush-agent say`, a chat
// with an agent on the person's host over its channel (lib/fleet/client/say.mjs), as `sagebrush-agent eval`, one
// evaluation on the person's host's kernel over its channel (lib/fleet/client/eval.mjs), or, as `sagebrush-agent fleet
// dev-init | dev-add-device`, the DEV / M0 identity fixture for a host reached with no server (lib/fleet/dev-init.mjs).
//
// This file's static graph is node-check alone: each mode is loaded only once it is chosen, so host mode, run as root,
// loads none of the chat agent's modules (its server, Claude, WebSocket, notebooks or tasks) and runs none of their
// initializers.

import "../lib/node-check.mjs"; // (first: an old Node.js is said before anything else loads)

if (process.argv[2] === "host") process.exit(await (await import("../lib/fleet/host/host-main.mjs")).main(process.argv.slice(3)));
else if (process.argv[2] === "say") process.exit(await (await import("../lib/fleet/client/say.mjs")).main(process.argv.slice(3)));
else if (process.argv[2] === "eval") process.exit(await (await import("../lib/fleet/client/eval.mjs")).main(process.argv.slice(3)));
else if (process.argv[2] === "fleet") process.exit(await (await import("../lib/fleet/dev-init.mjs")).main(process.argv.slice(3)));
else await import("./sagebrush-agent-chat.mjs");
