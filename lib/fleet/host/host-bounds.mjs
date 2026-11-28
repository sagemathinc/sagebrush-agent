// The host's structural bounds, shared by every module that sizes per-agent state, so none of them holds a smaller
// private cap than the host itself allows. The value lives in core (agent-bounds.mjs), shared with the services.
export { HOST_MAX_AGENTS } from "../core/agent-bounds.mjs";
