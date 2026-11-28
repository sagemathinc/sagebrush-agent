// The host's structural bounds, shared by every module that sizes per-agent state, so none of them holds a smaller
// private cap than the host itself allows (William, Nov 28 2026: "hundreds of agents ... no tiny limits").

/** The most agents one host can be granted (the grant's and the host records' bound). */
export const HOST_MAX_AGENTS = 4096;
