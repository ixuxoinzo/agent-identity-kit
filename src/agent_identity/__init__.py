"""agent-identity-kit: signed actions, scoped delegation, public audit log.

Know-your-agent tooling for autonomous agents acting on a human's behalf.
"""

from .identity import AgentIdentity
from .delegation import create_delegation, verify_delegation
from .action_log import ActionLog
from .policy import PolicyGuard

__version__ = "0.1.0"
__all__ = [
    "AgentIdentity",
    "create_delegation",
    "verify_delegation",
    "ActionLog",
    "PolicyGuard",
]
