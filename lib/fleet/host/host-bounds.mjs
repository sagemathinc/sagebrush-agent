// The host's structural bounds, shared by every module that sizes per-agent state, so none of them holds a smaller
// private cap than the host itself allows. The value lives in core (agent-bounds.mjs), shared with the services.
import { UID_RANGE } from "./registry.mjs";

export { HOST_MAX_AGENTS, GRANT_AGENTS_MAX } from "../core/agent-bounds.mjs";

/** The most agents a host's registry can ever hold: one uid each from UID_RANGE, never reused, and a retired or
 * deleted agent keeps its record. So anything sized by the registry's agents (pending proofs, a tag's live members)
 * is bounded by this, not by one grant's agents. */
export const REGISTRY_MAX_AGENTS = UID_RANGE[1] - UID_RANGE[0] + 1;
