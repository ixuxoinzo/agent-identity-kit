"""Tamper-evident public action log.

Every action an agent takes is appended as one JSON line:

    {"seq", "ts", "agent_id", "action", "params", "delegation_id",
     "prev_hash", "entry_hash", "signature"}

- ``prev_hash`` chains each entry to the previous one (genesis: 64 zeroes).
- ``entry_hash`` = SHA-256 of the canonical JSON of the entry WITHOUT
  ``entry_hash`` and ``signature``.
- ``signature`` = the agent's Ed25519 signature over ``entry_hash``.

Anyone with the agent's public key can verify the whole log offline:
sequence continuity, hash chain, entry hashes, and every signature.
Delete or alter one line and verification fails at that exact entry.
"""

import hashlib
import json
import os
from datetime import datetime, timezone

from .delegation import canonical_json
from .identity import AgentIdentity

GENESIS_HASH = "0" * 64


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def entry_hash(entry_without_hash_and_sig: dict) -> str:
    return hashlib.sha256(canonical_json(entry_without_hash_and_sig)).hexdigest()


class ActionLog:
    """Append-only JSONL log. One file per agent (or per run)."""

    def __init__(self, path: str):
        self.path = path

    def _read_entries(self) -> list[dict]:
        if not os.path.exists(self.path):
            return []
        entries = []
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
        return entries

    def append(
        self,
        agent: AgentIdentity,
        action: str,
        params: dict | None = None,
        delegation_id: str | None = None,
        ts: str | None = None,
    ) -> dict:
        entries = self._read_entries()
        prev_hash = entries[-1]["entry_hash"] if entries else GENESIS_HASH
        entry = {
            "seq": len(entries) + 1,
            "ts": ts or _now_iso(),
            "agent_id": agent.agent_id,
            "action": action,
            "params": dict(params or {}),
            "delegation_id": delegation_id,
            "prev_hash": prev_hash,
        }
        h = entry_hash(entry)
        entry["entry_hash"] = h
        entry["signature"] = agent.sign(bytes.fromhex(h)).hex()
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify(self, agent_public_key_hex: str) -> tuple[bool, list[str]]:
        """Verify the whole log. Returns (ok, [problems])."""
        entries = self._read_entries()
        problems: list[str] = []
        prev_hash = GENESIS_HASH
        agent_pubkey = bytes.fromhex(agent_public_key_hex)
        for i, entry in enumerate(entries):
            where = f"entry seq={entry.get('seq', '?')} (line {i + 1})"
            if entry.get("seq") != i + 1:
                problems.append(f"{where}: sequence break")
            if entry.get("prev_hash") != prev_hash:
                problems.append(f"{where}: hash chain broken")
            sig = entry.get("signature")
            h = entry.get("entry_hash")
            unsigned = {k: v for k, v in entry.items()
                        if k not in ("entry_hash", "signature")}
            if h != entry_hash(unsigned):
                problems.append(f"{where}: entry hash mismatch (tampered?)")
                prev_hash = h or prev_hash
                continue
            if not sig or not AgentIdentity.verify(
                bytes.fromhex(h), bytes.fromhex(sig), agent_pubkey
            ):
                problems.append(f"{where}: bad signature")
            prev_hash = h
        return (not problems, problems)

    def read_all(self) -> list[dict]:
        return self._read_entries()
