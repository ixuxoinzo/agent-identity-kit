"""Tests for identity, delegation, policy guard, and the action log —
including a full end-to-end run of the exact flow the kit exists for:
a principal delegates bounded rights to an agent; the agent acts;
anyone verifies the public log.
"""

import json
import os
import tempfile
import unittest

from agent_identity import (
    AgentIdentity,
    ActionLog,
    PolicyGuard,
    create_delegation,
    verify_delegation,
)


class TestIdentity(unittest.TestCase):
    def test_generate_and_sign_verify(self):
        ident = AgentIdentity.generate()
        self.assertTrue(ident.agent_id.startswith("agent:ed25519:"))
        msg = b"do the thing"
        sig = ident.sign(msg)
        self.assertTrue(AgentIdentity.verify(msg, sig, ident.public_key))

    def test_deterministic_from_seed(self):
        a = AgentIdentity.from_seed(b"\x01" * 32)
        b = AgentIdentity.from_seed(b"\x01" * 32)
        self.assertEqual(a.public_key_hex, b.public_key_hex)


class TestDelegation(unittest.TestCase):
    def setUp(self):
        self.principal = AgentIdentity.generate()
        self.agent = AgentIdentity.generate()

    def test_create_and_verify(self):
        doc = create_delegation(
            self.principal, self.agent.public_key_hex,
            allows=["buy", "sell", "skip"],
            limits={"max_actions": 5, "max_spend_usd": 5.0,
                    "per_action_max_usd": 1.0},
            expires_at="2026-12-31T00:00:00Z",
        )
        self.assertTrue(verify_delegation(doc, self.principal.public_key_hex))

    def test_tampered_allows_fails(self):
        doc = create_delegation(
            self.principal, self.agent.public_key_hex, allows=["buy"])
        doc["allows"] = ["buy", "withdraw_all_funds"]
        self.assertFalse(verify_delegation(doc, self.principal.public_key_hex))

    def test_wrong_principal_fails(self):
        other = AgentIdentity.generate()
        doc = create_delegation(
            self.principal, self.agent.public_key_hex, allows=["buy"])
        self.assertFalse(verify_delegation(doc, other.public_key_hex))

    def test_empty_allows_rejected(self):
        with self.assertRaises(ValueError):
            create_delegation(self.principal, self.agent.public_key_hex,
                              allows=[])


class TestPolicyGuard(unittest.TestCase):
    def setUp(self):
        self.principal = AgentIdentity.generate()
        self.agent = AgentIdentity.generate()
        self.doc = create_delegation(
            self.principal, self.agent.public_key_hex,
            allows=["buy", "sell", "skip"],
            limits={"max_actions": 2, "max_spend_usd": 2.0,
                    "per_action_max_usd": 1.0},
            expires_at="2026-12-31T00:00:00Z",
        )

    def test_allowed_action(self):
        ok, _ = PolicyGuard(self.doc).check("buy", spend_usd=1.0)
        self.assertTrue(ok)

    def test_disallowed_action(self):
        ok, reason = PolicyGuard(self.doc).check("withdraw_all_funds")
        self.assertFalse(ok)
        self.assertIn("not in delegation", reason)

    def test_per_action_cap(self):
        ok, _ = PolicyGuard(self.doc).check("buy", spend_usd=1.01)
        self.assertFalse(ok)

    def test_total_spend_cap(self):
        ok, _ = PolicyGuard(self.doc).check(
            "buy", spend_usd=1.0, spent_usd_so_far=1.5)
        self.assertFalse(ok)

    def test_max_actions(self):
        ok, _ = PolicyGuard(self.doc).check("skip", actions_used_so_far=2)
        self.assertFalse(ok)


class TestActionLog(unittest.TestCase):
    def test_append_and_verify(self):
        agent = AgentIdentity.generate()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "log.jsonl")
            log = ActionLog(path)
            log.append(agent, "buy", {"mint": "DemoMint1", "usd": 1.0})
            log.append(agent, "sell", {"mint": "DemoMint1", "x": 5.0})
            ok, problems = log.verify(agent.public_key_hex)
            self.assertTrue(ok, problems)
            self.assertEqual(len(log.read_all()), 2)

    def test_tamper_detected(self):
        agent = AgentIdentity.generate()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "log.jsonl")
            log = ActionLog(path)
            log.append(agent, "buy", {"mint": "DemoMint1", "usd": 1.0})
            log.append(agent, "sell", {"mint": "DemoMint1", "x": 5.0})
            # Attacker edits the first entry's spend after the fact.
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            entry = json.loads(lines[0])
            entry["params"]["usd"] = 999.0
            lines[0] = json.dumps(entry, sort_keys=True) + "\n"
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(lines)
            ok, problems = log.verify(agent.public_key_hex)
            self.assertFalse(ok)
            self.assertTrue(any("hash mismatch" in p or "signature" in p
                                for p in problems))

    def test_end_to_end_delegated_run(self):
        """Principal delegates $1/action, 5 actions max; agent acts within
        bounds; a third party verifies delegation + log with public keys
        only."""
        principal = AgentIdentity.generate()
        agent = AgentIdentity.generate()
        doc = create_delegation(
            principal, agent.public_key_hex,
            allows=["buy", "sell", "skip"],
            limits={"max_actions": 5, "max_spend_usd": 5.0,
                    "per_action_max_usd": 1.0},
            expires_at="2026-12-31T00:00:00Z",
        )
        # Third-party check: delegation is real.
        self.assertTrue(verify_delegation(doc, principal.public_key_hex))
        guard = PolicyGuard(doc)
        with tempfile.TemporaryDirectory() as d:
            log = ActionLog(os.path.join(d, "log.jsonl"))
            spent, used = 0.0, 0
            for action, spend in [("skip", 0.0), ("buy", 1.0), ("sell", 0.0)]:
                ok, reason = guard.check(action, spend_usd=spend,
                                         spent_usd_so_far=spent,
                                         actions_used_so_far=used)
                self.assertTrue(ok, reason)
                log.append(agent, action, {"usd": spend},
                           delegation_id=doc["id"])
                spent += spend
                used += 1
            # One action outside the delegation is refused, not logged.
            ok, _ = guard.check("withdraw_all_funds")
            self.assertFalse(ok)
            ok, problems = log.verify(agent.public_key_hex)
            self.assertTrue(ok, problems)


if __name__ == "__main__":
    unittest.main()
