"""Agent identity: an Ed25519 keypair IS the agent's identity.

No usernames, no passwords, no central registry. Whoever holds the secret
key is the agent; the public key is its identifier. A principal (the human
or system that owns the agent) delegates to that public key — see
``delegation.py``.

Identity format: ``agent:ed25519:<64 hex chars of public key>``.
"""

import os

from . import ed25519

PRIVATE_KEY_BYTES = 32


class AgentIdentity:
    """An agent's Ed25519 identity. Holds the secret key in memory only."""

    def __init__(self, secret_key: bytes):
        if len(secret_key) != PRIVATE_KEY_BYTES:
            raise ValueError("secret key must be 32 bytes")
        self._secret_key = bytes(secret_key)
        self._public_key = ed25519.publickey(self._secret_key)

    @classmethod
    def generate(cls) -> "AgentIdentity":
        """Create a fresh identity from OS randomness."""
        return cls(os.urandom(PRIVATE_KEY_BYTES))

    @classmethod
    def from_seed(cls, seed: bytes) -> "AgentIdentity":
        """Deterministic identity from a 32-byte seed (tests/demos only)."""
        return cls(seed)

    @classmethod
    def from_hex(cls, secret_hex: str) -> "AgentIdentity":
        return cls(bytes.fromhex(secret_hex))

    @property
    def public_key(self) -> bytes:
        return self._public_key

    @property
    def public_key_hex(self) -> str:
        return self._public_key.hex()

    @property
    def agent_id(self) -> str:
        return f"agent:ed25519:{self.public_key_hex}"

    def sign(self, message: bytes) -> bytes:
        return ed25519.signature(message, self._secret_key, self._public_key)

    def export_secret_hex(self) -> str:
        """Return the secret key as hex. Store it with 0600 permissions,
        never commit it, never send it anywhere. If it leaks, the identity
        is compromised: generate a new one and revoke the old delegation."""
        return self._secret_key.hex()

    @staticmethod
    def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
        try:
            return ed25519.checkvalid(signature, message, public_key)
        except ValueError:
            return False

    @staticmethod
    def verify_hex(message: bytes, signature_hex: str, public_key_hex: str) -> bool:
        return AgentIdentity.verify(
            message, bytes.fromhex(signature_hex), bytes.fromhex(public_key_hex)
        )
