// The fleet protocol package (design: agent-autonomous-schemas.md r2.3, sha256 db905c9d72ba5d4e…dddc7e3) in Node: the
// pure core (./core/, which a page loads as it is) with Node's crypto backend and the schemas from disk installed.
// The byte, key and envelope functions here are synchronous (the host stack's API); the chain, the verifiers and
// recovery are the core's, async. The browser lane's modules live beside it in ./browser/, the host's in ./host/.

import "./node-crypto.mjs";
import "./schemas.mjs";

export { FREEZE } from "./core/schemas.mjs";
export { FleetError, refuse, ID, isId, newId, idOfBytes, bytesOfId, b64, unb64, B64LEN, sha256, sha256b64, utf8, enc, concat, bytesEqual } from "./bytes.mjs";
export { canonText, canonBytes, parseCanonical, SIGNED_MAX, SIGNED_DEPTH } from "./core/canonical.mjs";
export { verifyStrict, checkPublicKey, canonicalPoint, smallOrder, keyId, keyFromSeed } from "./ed25519.mjs";
export { AUDIENCES, TYPES, signedBytes, seal, sealAdd, open } from "./envelope.mjs";
export { compile } from "./schema.mjs";
export { FLEET_SCHEMA, REASONS, bodyValidator } from "./schemas.mjs";
export { apply as applyChainEntry, replay as replayChain, deviceKey, requireTier, serviceKeyAt, leaseKeyAt, REPO_ID_PART, repoBinding, repoKeyFp, checkRepoKey } from "./core/chain.mjs";
export { newRecoveryCode, showCode, readCode, recoveryKey } from "./core/recovery.mjs";
export { openByBound, openBrowserSession, SESSION_SUITES, SESSION_MODES, SESSION_SCOPES, HOST_SCOPE_KEY, STREAMS_SLOT_SUFFIX, sessionSlot, sessionScope, allowsStreams, canonicalPath, hostFingerprint, deviceFingerprint, fleetFingerprint, showFingerprint, narrowsOnly, preimageHash, verifyHostCert, verifyGrant, verifyGrantAck, verifyAgentMessage, verifyAgentReply, verifyHostOp, verifyRevocation, verifyApproval, verifyAgentTransfer, verifyTransferReceipt, checkTransferForHost, verifyLeaseRequest, verifyExecutionLease, verifyFenceAck, verifyRepoKey, verifyRepoOffer } from "./core/verify.mjs";
export { HPKE, deriveKeyPair, setupSender, setupRecipient, seal as hpkeSeal, open as hpkeOpen, sendExport as hpkeSendExport, receiveExport as hpkeReceiveExport } from "./core/hpke.mjs";
export { encKeyId, sealPackage, verifyPackage, sealCap, openCap } from "./core/sealed.mjs";
export {
  HOST_CANDIDATES_TYPE, FLEET_LISTEN_PORT, CANDIDATES_MAX, SEALED_RECIPIENTS_MAX, ADDR_MAX, CANDIDATES_LIFE_MS, SEALED_PLAIN_MAX, HOST_CANDIDATES_MAX,
  parseAddr, parseIp, sealHostCandidates, openHostCandidates, usableCandidates, dialAllowed,
} from "./core/candidates.mjs";
export { HOST_MESSAGE_TYPE, MESSAGE_TEXT_MAX, MESSAGE_LIFE_MS, MESSAGE_RATE_PER_MIN, MESSAGE_SKEW_MS, signHostMessage, verifyHostMessage, checkAgentMessage, checkAgentRights, pairAllowed } from "./core/host-message.mjs";
export {
  FLEET_HEAD_TYPE, RECEIPT_LIFE_MS, RECEIPT_SKEW_MS, RECEIPT_AGE_MS, FRESHNESS_DEADLINE_MS, FRESHNESS_CONTROL_EVENTS, verifyFleetHead, finalizeFleetHead, freshInit, freshness,
} from "./core/fleet-head.mjs";
