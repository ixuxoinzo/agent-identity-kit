"""`aik` command-line tool.

    aik keygen --out agent.key            # new agent identity (0600 file)
    aik delegate --principal owner.key --agent <agent pubkey hex> \\
        --allows buy sell skip --max-spend-usd 5 --max-actions 5 \\
        --expires 2026-12-31T00:00:00Z --out delegation.json
    aik act --key agent.key --log actions.jsonl --delegation delegation.json \\
        --action buy --params '{"mint":"...","usd":1.0}' --spend 1.0
    aik verify --log actions.jsonl --agent <agent pubkey hex>

Key files hold raw secret keys: keep them 0600, never commit them.
The CLI refuses to write a key file if one already exists, so an
identity cannot be silently overwritten.
"""

import argparse
import json
import os
import stat
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from agent_identity.action_log import ActionLog  # noqa: E402
from agent_identity.delegation import create_delegation, verify_delegation  # noqa: E402
from agent_identity.identity import AgentIdentity  # noqa: E402
from agent_identity.policy import PolicyGuard  # noqa: E402


def _write_key_file(path: str, secret_hex: str) -> None:
    if os.path.exists(path):
        raise SystemExit(f"refusing to overwrite existing key file: {path}")
    with open(path, "w", encoding="utf-8") as f:
        f.write(secret_hex + "\n")
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def _load_identity(path: str) -> AgentIdentity:
    with open(path, encoding="utf-8") as f:
        return AgentIdentity.from_hex(f.read().strip())


def _load_json(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def cmd_keygen(args) -> int:
    ident = AgentIdentity.generate()
    _write_key_file(args.out, ident.export_secret_hex())
    print(f"agent_id: {ident.agent_id}")
    print(f"key saved to {args.out} (0600). Keep it secret, keep it safe.")
    return 0


def cmd_delegate(args) -> int:
    principal = _load_identity(args.principal)
    limits = {}
    if args.max_actions is not None:
        limits["max_actions"] = args.max_actions
    if args.max_spend_usd is not None:
        limits["max_spend_usd"] = args.max_spend_usd
    if args.per_action_max_usd is not None:
        limits["per_action_max_usd"] = args.per_action_max_usd
    doc = create_delegation(
        principal,
        args.agent,
        allows=args.allows,
        limits=limits,
        expires_at=args.expires,
    )
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
    print(f"delegation {doc['id']} written to {args.out}")
    return 0


def cmd_act(args) -> int:
    agent = _load_identity(args.key)
    log = ActionLog(args.log)
    delegation = _load_json(args.delegation) if args.delegation else None
    params = json.loads(args.params) if args.params else {}
    if delegation is not None:
        if not verify_delegation(delegation, delegation["principal"]):
            print("delegation signature INVALID — refusing to act")
            return 2
        spent = sum(
            float(e["params"].get("usd", 0.0))
            for e in log.read_all()
            if e["action"] in ("buy",)
        )
        used = len(log.read_all())
        guard = PolicyGuard(delegation)
        allowed, reason = guard.check(
            args.action,
            spend_usd=args.spend,
            spent_usd_so_far=spent,
            actions_used_so_far=used,
        )
        if not allowed:
            print(f"DENIED by policy guard: {reason}")
            log.append(agent, "denied", {
                "attempted_action": args.action, "reason": reason,
            }, delegation_id=delegation["id"])
            return 3
    entry = log.append(
        agent, args.action, params,
        delegation_id=delegation["id"] if delegation else None,
    )
    print(f"logged seq={entry['seq']} action={args.action} "
          f"entry_hash={entry['entry_hash'][:16]}...")
    return 0


def cmd_verify(args) -> int:
    log = ActionLog(args.log)
    ok, problems = log.verify(args.agent)
    if ok:
        print(f"OK: {len(log.read_all())} entries, chain + signatures valid")
        return 0
    print("LOG INVALID:")
    for p in problems:
        print(" - " + p)
    return 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="aik", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="create a new agent identity")
    k.add_argument("--out", required=True)
    k.set_defaults(fn=cmd_keygen)

    d = sub.add_parser("delegate", help="principal delegates scoped rights")
    d.add_argument("--principal", required=True, help="principal key file")
    d.add_argument("--agent", required=True, help="agent public key (hex)")
    d.add_argument("--allows", nargs="+", required=True)
    d.add_argument("--max-actions", type=int)
    d.add_argument("--max-spend-usd", type=float)
    d.add_argument("--per-action-max-usd", type=float)
    d.add_argument("--expires", help="ISO UTC, e.g. 2026-12-31T00:00:00Z")
    d.add_argument("--out", required=True)
    d.set_defaults(fn=cmd_delegate)

    a = sub.add_parser("act", help="record a signed, policy-checked action")
    a.add_argument("--key", required=True)
    a.add_argument("--log", required=True)
    a.add_argument("--delegation")
    a.add_argument("--action", required=True)
    a.add_argument("--params", default="{}")
    a.add_argument("--spend", type=float, default=0.0)
    a.set_defaults(fn=cmd_act)

    v = sub.add_parser("verify", help="verify a log's chain + signatures")
    v.add_argument("--log", required=True)
    v.add_argument("--agent", required=True, help="agent public key (hex)")
    v.set_defaults(fn=cmd_verify)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
