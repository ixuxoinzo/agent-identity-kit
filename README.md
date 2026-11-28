# agent-identity-kit

**Know your agent.** Signed actions, scoped delegation, and a public audit
log — so that when an autonomous agent books, pays, or signs in your name,
anyone on the other end can check that it is really yours, and that it did
only what you allowed.

This answers the Sentient Foundation's open request **"Know Your Agent"**
([product requests](https://sentient.foundation/product-requests)): *"We
solved this for websites with certificates, for keys with transparency
logs. For the agents now acting for us, we have nothing... signed actions,
delegations scoped to exactly what an agent may touch, a public log anyone
can check."*

## The problem, from real operation

Autonomous agents already move money and call tools while no one watches.
This kit grew out of running one: a Solana paper-trading bot that acts
under hard rules ($1 per coin, sell-all at 5x, strict filters) and keeps a
structured JSONL log of every decision. The log was useful — but it was
also trivially forgeable: anyone could rewrite history, and nothing proved
the agent was acting inside the authority its owner gave it.

This kit closes that gap with three small, inspectable pieces:

1. **Identity** — an Ed25519 keypair *is* the agent. No usernames, no
   central registry. The public key is the identifier.
2. **Delegation** — the owner signs a document granting the agent exactly
   the actions it may perform, with hard caps (max actions, max spend,
   per-action cap) and an expiry. Anything outside it is refused
   *before* it happens.
3. **Public log** — every action is a signed, hash-chained JSONL entry.
   Anyone with the agent's public key can verify the whole log offline.
   Edit one line and verification fails at that exact entry.

Zero dependencies. Pure Python 3.9+. The Ed25519 implementation is in-tree
and checked against the RFC 8032 test vectors.

## Quick start

```bash
# 1. Create identities (owner + agent). Keys are 0600 files — never commit them.
python3 -m agent_identity.cli keygen --out owner.key
python3 -m agent_identity.cli keygen --out agent.key

# 2. The owner delegates: this agent may buy/sell/skip, $1 max per action,
#    $5 total, 5 actions max, until end of year.
python3 -m agent_identity.cli delegate --principal owner.key \
  --agent $(python3 -c "from agent_identity.identity import AgentIdentity; print(AgentIdentity.from_hex(open('agent.key').read().strip()).public_key_hex)") \
  --allows buy sell skip --max-spend-usd 5 --per-action-max-usd 1 \
  --max-actions 5 --expires 2026-12-31T00:00:00Z --out delegation.json

# 3. The agent acts. Out-of-scope actions are refused and the refusal is logged.
python3 -m agent_identity.cli act --key agent.key --log actions.jsonl \
  --delegation delegation.json --action buy \
  --params '{"mint":"DemoMintBBB","usd":1.0}' --spend 1.0

# 4. Anyone verifies the log with only the agent's public key.
python3 -m agent_identity.cli verify --log actions.jsonl --agent <agent pubkey hex>
```

Or in Python:

```python
from agent_identity import AgentIdentity, ActionLog, PolicyGuard, create_delegation

principal = AgentIdentity.generate()
agent = AgentIdentity.generate()

delegation = create_delegation(
    principal, agent.public_key_hex,
    allows=["buy", "sell", "skip"],
    limits={"max_actions": 5, "max_spend_usd": 5.0, "per_action_max_usd": 1.0},
    expires_at="2026-12-31T00:00:00Z",
)

log = ActionLog("actions.jsonl")
guard = PolicyGuard(delegation)
allowed, reason = guard.check("buy", spend_usd=1.0)
assert allowed, reason
log.append(agent, "buy", {"mint": "DemoMintBBB", "usd": 1.0},
           delegation_id=delegation["id"])

ok, problems = log.verify(agent.public_key_hex)
assert ok, problems
```

See `examples/meme_bot_demo.py` for a full run, including a refused
out-of-scope action and the verification step.

## Design

| Piece | File | What it guarantees |
|---|---|---|
| Ed25519 signatures | `src/agent_identity/ed25519.py` | Pure-Python, RFC 8032 vectors pass. No dependency to audit. |
| Identity | `identity.py` | Keypair = identity; `agent:ed25519:<pubkey hex>`. |
| Delegation | `delegation.py` | Signed by the principal; canonical JSON; tamper-evident. |
| Policy guard | `policy.py` | Local, dumb, no network: allows-list, expiry, spend/action caps. |
| Action log | `action_log.py` | Hash-chained, signed JSONL; offline verification. |

What this kit is **not**: it is not a sandbox, not a full
capability-security OS, and not HSM-grade cryptography (the Ed25519 code
is not constant-time — see the module docstring). It is the *identity and
audit layer* other tools build on: sandboxing, red-teaming, and verifiable
inference all need to know *whose* agent acted and *whether it was
allowed to*.

## Sentient principles, mapped

- **Open** — MIT licensed; the whole essential component is open.
- **Yours to keep** — keys live on your machine; no server, no account.
- **Accessible** — runs on any Python 3.9+, no install, no API key.
- **Private by default** — verification is offline; the log reveals only
  what you choose to publish.
- **Empowering, not extractive** — it hands owners control over their own
  agents instead of harvesting their activity.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Roadmap (grant milestones)

- **M1** — Core v0.2: delegation revocation, multi-principal support, PyPI
  packaging, security review of the crypto module.
- **M2** — Reference integrations: adapter for a real agent harness (the
  paper-trading bot as a public demo), a static audit-log viewer that
  verifies a log in the browser, attack-scenario evals (replay, tamper,
  scope-escape).
- **M3** — v1.0 stable API, community feedback round, hosted public demo
  of a verified log.

## License

MIT. See `LICENSE`.
