// Noise_IK_25519 with SHA256 for Node (a host, the app's net sidecar): noise-core.mjs over the node:crypto adapter.
// The exports are as before the split (channel-8a API §4); the state machine and its rules are in noise-core.mjs.

import "../node-crypto.mjs"; // (as before the split: a Node entry installs the fleet core's Node crypto backend)
import { makeNoise } from "./noise-core.mjs";
import { nodeCrypto } from "./crypto-node.mjs";

export { PROTOCOL, SUITES, MAX_MESSAGE } from "./noise-core.mjs";
export { x25519Key, x25519KeyFromPrivate, x25519Generate } from "./crypto-node.mjs";
export const { initiator, responder, atNonce } = makeNoise(nodeCrypto);
