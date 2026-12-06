"""Single-use approval tokens for the risk-based human gate (Module 4).

The proxy cannot draw a dialog, so it answers a gated call with a JSON-RPC error
carrying a token. The host shows the operator the server, tool, reason and taint
state; if the operator allows it, the host retries with
``params._meta.ztmcp_approval = <token>``. Tokens are bound to a digest of the
call so they cannot be replayed for a different action.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass, field


def call_digest(tool: str, args: dict) -> str:
    import json

    payload = json.dumps({"tool": tool, "args": args}, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


@dataclass
class _Token:
    token: str
    digest: str
    created: float
    expires: float
    used: bool = False
    decision: str | None = None


@dataclass
class ApprovalBroker:
    ttl_seconds: int = 30
    _tokens: dict[str, _Token] = field(default_factory=dict)

    def issue(self, tool: str, args: dict) -> tuple[str, float]:
        token = "apv_" + secrets.token_hex(8)
        now = time.time()
        self._tokens[token] = _Token(
            token=token,
            digest=call_digest(tool, args),
            created=now,
            expires=now + self.ttl_seconds,
        )
        return token, self.ttl_seconds

    def consume(self, token: str, tool: str, args: dict) -> str:
        """Return 'ok' | 'unknown' | 'used' | 'expired' | 'mismatch' | 'denied'."""
        rec = self._tokens.get(token)
        if rec is None:
            return "unknown"
        if rec.decision == "deny":
            return "denied"
        if rec.used:
            return "used"
        if time.time() > rec.expires:
            return "expired"
        if rec.digest != call_digest(tool, args):
            return "mismatch"
        rec.used = True
        return "ok"

    def record_decision(self, token: str, decision: str) -> bool:
        rec = self._tokens.get(token)
        if rec is None:
            return False
        rec.decision = decision
        return True

    def revoke(self, token: str) -> None:
        rec = self._tokens.get(token)
        if rec:
            rec.used = True
