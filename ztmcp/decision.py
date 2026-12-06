"""Policy decision type shared by every module.

The four decisions are the ones specified in paper Section VI: ALLOW,
QUARANTINE, BLOCK, REQUIRE_APPROVAL. Every decision carries the module and rule
that produced it so the audit log can be replayed by the evaluator.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ALLOW = "ALLOW"
QUARANTINE = "QUARANTINE"
BLOCK = "BLOCK"
REQUIRE_APPROVAL = "REQUIRE_APPROVAL"

_ENFORCING = {QUARANTINE, BLOCK, REQUIRE_APPROVAL}


@dataclass(frozen=True)
class Decision:
    action: str
    module: str
    rule_id: str
    reason: str
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def is_enforcing(self) -> bool:
        return self.action in _ENFORCING

    @property
    def is_hard_block(self) -> bool:
        return self.action in {QUARANTINE, BLOCK}

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "module": self.module,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "details": self.details,
        }


def allow(module: str, rule_id: str = "none", reason: str = "", **details: Any) -> Decision:
    return Decision(ALLOW, module, rule_id, reason, dict(details))


def quarantine(module: str, rule_id: str, reason: str, **details: Any) -> Decision:
    return Decision(QUARANTINE, module, rule_id, reason, dict(details))


def block(module: str, rule_id: str, reason: str, **details: Any) -> Decision:
    return Decision(BLOCK, module, rule_id, reason, dict(details))


def require_approval(module: str, rule_id: str, reason: str, **details: Any) -> Decision:
    return Decision(REQUIRE_APPROVAL, module, rule_id, reason, dict(details))
