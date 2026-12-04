"""The fleet protocol's reference verifier in Python (design agent-autonomous-schemas.md r2.3 §9).

A second, independent implementation of the JavaScript core's verifying side (lib/fleet/core): canonical JSON, strict
Ed25519, the envelope, the device chain, the object verifiers, the closed schema validator, HPKE and the host's side of
sealed packages and capability mints. It signs and seals nothing for real use. It must give every case of
test/fixtures/fleet-fixtures.json and test/fixtures/fleet-hpke-fixtures.json the JavaScript checker's result.
"""

from .candidates import dial_allowed, open_host_candidates, parse_addr, parse_ip, usable_candidates
from .chain import device_key, lease_key_at, replay, require_tier, service_key_at
from .chain import apply as apply_chain_entry
from .core import FleetError, b64, canon_text, is_id, key_id, parse_canonical, unb64, verify_strict
from .envelope import open_envelope
from .fleet_head import finalize_fleet_head, fresh_init, freshness, verify_fleet_head
from .hpke import derive_key_pair
from .host_message import check_agent_message, check_agent_rights, pair_allowed, verify_host_message
from .sealed import open_cap, verify_package
from .verify import (
    HOST_SCOPE_KEY, STREAMS_SLOT_SUFFIX, allows_streams, session_slot, check_transfer_for_host, open_browser_session, open_by_bound, session_scope, verify_agent_transfer, verify_approval, verify_grant, verify_grant_ack, verify_host_cert, verify_host_op,
    verify_execution_lease, verify_fence_ack, verify_lease_request, verify_repo_key, verify_repo_offer, verify_revocation, verify_transfer_receipt,
)

__all__ = [
    "FleetError", "apply_chain_entry", "b64", "canon_text", "derive_key_pair", "device_key", "is_id", "key_id",
    "open_cap", "open_envelope", "parse_canonical", "replay", "require_tier", "service_key_at", "lease_key_at", "unb64",
    "HOST_SCOPE_KEY", "STREAMS_SLOT_SUFFIX", "allows_streams", "session_slot", "check_transfer_for_host", "open_browser_session", "open_by_bound", "session_scope", "verify_agent_transfer", "verify_transfer_receipt", "verify_lease_request", "verify_execution_lease", "verify_fence_ack", "verify_repo_key", "verify_repo_offer",
    "verify_approval", "verify_grant", "verify_grant_ack", "verify_host_cert", "verify_host_op", "verify_package",
    "verify_revocation", "verify_strict", "open_host_candidates", "parse_addr", "usable_candidates",
    "check_agent_message", "check_agent_rights", "pair_allowed", "verify_host_message", "fresh_init", "freshness", "verify_fleet_head", "finalize_fleet_head", "dial_allowed", "parse_ip",
]
