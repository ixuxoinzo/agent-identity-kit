"""Policy guard: refuse anything outside the delegation, BEFORE acting.

The guard is the "safe hands" half of the kit. It checks an intended
action against the delegation the agent holds:

1. The action type must be in ``delegation["allows"]``.
2. The delegation must not be expired (``expires_at`` vs now).
3. ``max_actions`` must not be exceeded (caller supplies actions used).
4. ``per_action_max_usd`` must not be exceeded by this action's spend.
5. ``max_spend_usd`` must not be exceeded in total (caller supplies
   spend so far + this action's spend).

The guard is deliberately dumb and local: no network, no model, no
judgment calls. If it says no, the action does not happen and the
refusal itself can be logged as a ``denied`` entry.
"""

from datetime import datetime, timezone


def _parse_ts(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


class PolicyGuard:
    def __init__(self, delegation: dict):
        self.delegation = delegation

    def check(
        self,
        action: str,
        spend_usd: float = 0.0,
        spent_usd_so_far: float = 0.0,
        actions_used_so_far: int = 0,
        now: datetime | None = None,
    ) -> tuple[bool, str]:
        """Return (allowed, reason). ``reason`` is human-readable and safe
        to log."""
        now = now or datetime.now(timezone.utc)
        limits = self.delegation.get("limits", {})

        if action not in self.delegation.get("allows", []):
            return False, f"action '{action}' not in delegation allows list"
        if now > _parse_ts(self.delegation["expires_at"]):
            return False, "delegation expired at " + self.delegation["expires_at"]
        max_actions = limits.get("max_actions")
        if max_actions is not None and actions_used_so_far >= max_actions:
            return False, f"max_actions limit reached ({max_actions})"
        per_action = limits.get("per_action_max_usd")
        if per_action is not None and spend_usd > per_action:
            return False, (
                f"spend ${spend_usd} exceeds per-action cap ${per_action}"
            )
        max_spend = limits.get("max_spend_usd")
        if max_spend is not None and spent_usd_so_far + spend_usd > max_spend:
            return False, (
                f"total spend ${spent_usd_so_far + spend_usd} exceeds cap "
                f"${max_spend}"
            )
        return True, "allowed"
