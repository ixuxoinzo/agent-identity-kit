"""Demo: a meme-coin paper-trading agent, run under identity + delegation.

This replays the shape of a real agent workflow — the Solana meme-coin
paper-trading bot (structured JSONL logs, $1 per coin, 5x sell-all,
hard rules) — but every action is now:

1. checked against a signed delegation BEFORE it happens, and
2. recorded as a signed, hash-chained entry in a public log anyone
   can verify.

All keys are generated in memory for the demo. All mints are synthetic.
No real funds, no real network calls.

    python3 examples/meme_bot_demo.py
"""

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from agent_identity import (  # noqa: E402
    ActionLog,
    AgentIdentity,
    PolicyGuard,
    create_delegation,
    verify_delegation,
)


def main() -> int:
    # The human principal and the trading agent are different identities.
    principal = AgentIdentity.generate()
    agent = AgentIdentity.generate()

    delegation = create_delegation(
        principal,
        agent.public_key_hex,
        allows=["skip", "buy", "sell"],
        limits={
            "max_actions": 5,
            "max_spend_usd": 5.0,
            "per_action_max_usd": 1.0,
        },
        expires_at="2026-12-31T00:00:00Z",
    )
    print(f"principal : {principal.agent_id[:32]}...")
    print(f"agent     : {agent.agent_id[:32]}...")
    print(f"delegation: {delegation['id']} "
          f"(allows {delegation['allows']}, caps {delegation['limits']})")
    assert verify_delegation(delegation, principal.public_key_hex)

    guard = PolicyGuard(delegation)
    tmp = tempfile.mkdtemp()
    log_path = os.path.join(tmp, "demo-actions.jsonl")
    log = ActionLog(log_path)

    # The same decisions the paper-trading bot makes: skip / buy / sell.
    # "spend" is paper money, exactly like the bot's $1 simulation.
    script = [
        ("skip", 0.0, {"mint": "DemoMintAAA", "reason": "entry mcap too high"}),
        ("buy", 1.0, {"mint": "DemoMintBBB", "usd": 1.0}),
        ("sell", 0.0, {"mint": "DemoMintBBB", "x": 5.07}),
        ("buy", 1.0, {"mint": "DemoMintCCC", "usd": 1.0}),
        # This one is OUTSIDE the delegation and must be refused.
        ("withdraw_all_funds", 0.0, {"usd": 999.0}),
    ]
    spent, used = 0.0, 0
    for action, spend, params in script:
        ok, reason = guard.check(action, spend_usd=spend,
                                 spent_usd_so_far=spent,
                                 actions_used_so_far=used)
        if not ok:
            print(f"DENIED   : {action} — {reason}")
            log.append(agent, "denied",
                       {"attempted_action": action, "reason": reason},
                       delegation_id=delegation["id"])
            used += 1
            continue
        entry = log.append(agent, action, params,
                           delegation_id=delegation["id"])
        spent += spend
        used += 1
        print(f"logged   : seq={entry['seq']} {action} "
              f"hash={entry['entry_hash'][:12]}...")

    ok, problems = log.verify(agent.public_key_hex)
    print(f"verify   : {'OK' if ok else 'FAILED'} "
          f"({len(log.read_all())} entries)")
    for p in problems:
        print("  - " + p)

    print(f"\nlog file : {log_path}")
    print("Try tampering with a line, then re-run:")
    print(f"  python3 -m agent_identity.cli verify --log {log_path} "
          f"--agent {agent.public_key_hex}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
