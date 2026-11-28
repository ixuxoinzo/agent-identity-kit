"""Scoped delegation: a principal grants an agent exactly the permissions
it needs — and nothing more.

A delegation is a JSON document signed by the PRINCIPAL (the human/owner),
not by the agent. It states:

- ``principal`` — the principal's public key (hex). Who is responsible.
- ``agent`` — the agent's public key (hex). Who may act.
- ``allows`` — the exact action types the agent may perform.
- ``limits`` — hard caps: ``max_actions`` (count), ``max_spend_usd``
  (total), ``per_action_max_usd`` (per single action).
- ``expires_at`` — ISO-8601 UTC timestamp after which the delegation dies.
- ``issued_at``, ``nonce`` — replay protection / uniqueness.

Anyone can verify a delegation with only the principal's public key. The
agent presents the delegation alongside its signed actions; verifiers check
both (see ``policy.py`` and ``action_log.py``).

The delegation ID is the first 16 hex chars of the SHA-256 of the
canonical JSON of the document WITHOUT its signature.
"""

import hashlib
import json
import secrets
from datetime import datetime, timezone

from .identity import AgentIdentity


def canonical_json(obj) -> bytes:
    """Canonical encoding: sorted keys, no whitespace. Sign this, always."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def create_delegation(
    principal: AgentIdentity,
    agent_public_key_hex: str,
    allows,
    limits=None,
    expires_at: str | None = None,
    issued_at: str | None = None,
) -> dict:
    """Build and sign a delegation. ``allows`` is a list of action-type
    strings, e.g. ["buy", "sell", "skip"]. ``limits`` may contain
    ``max_actions``, ``max_spend_usd``, ``per_action_max_usd``."""
    if not allows:
        raise ValueError("delegation must allow at least one action type")
    doc = {
        "version": 1,
        "principal": principal.public_key_hex,
        "agent": agent_public_key_hex,
        "allows": sorted(set(allows)),
        "limits": dict(limits or {}),
        "issued_at": issued_at or _now_iso(),
        "expires_at": expires_at or "2999-01-01T00:00:00Z",
        "nonce": secrets.token_hex(8),
    }
    doc["id"] = "del_" + hashlib.sha256(canonical_json(doc)).hexdigest()[:16]
    doc["signature"] = principal.sign(canonical_json(doc)).hex()
    return doc


def verify_delegation(doc: dict, principal_public_key_hex: str) -> bool:
    """Verify a delegation's signature and that it names the expected
    principal. Expiry is NOT checked here — that is the policy guard's job
    (``policy.py``), so a stored delegation can be inspected after expiry."""
    if doc.get("principal") != principal_public_key_hex:
        return False
    sig = doc.get("signature")
    if not sig:
        return False
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    try:
        return AgentIdentity.verify_hex(
            canonical_json(unsigned), sig, principal_public_key_hex
        )
    except (ValueError, TypeError):
        return False
