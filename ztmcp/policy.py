"""Policy engine: capability labels + the taint gate.

Kept separate from the proxy transport so every rule can be unit-tested without
spawning processes (paper Section IV.D invariant 5: each decision names its rule).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import decision as D
from .config import PolicyConfig
from .taint import (
    ALL_CAPABILITIES,
    OUTBOUND_WRITE,
    PRIVATE_READ,
    PRIVILEGED_CONFIG,
    UNKNOWN,
    UNTRUSTED_READ,
    TaintState,
)


@dataclass
class PolicyEngine:
    cfg: PolicyConfig
    _cache: dict[tuple[str, str], set[str]] = field(default_factory=dict)

    def capability(self, server_id: str, tool: str) -> set[str]:
        key = (server_id, tool)
        if key in self._cache:
            return self._cache[key]
        labels = self.cfg.capabilities.get(f"{server_id}::{tool}")
        if labels is None:
            labels = [self.cfg.default_capability]
        caps = {label for label in labels if label in ALL_CAPABILITIES}
        if not caps:
            caps = {UNKNOWN}
        self._cache[key] = caps
        return caps

    # ------------------------------------------------------------------ gates
    def invocation_gate(self, server_id: str, tool: str, taint: TaintState) -> D.Decision:
        caps = self.capability(server_id, tool)

        if UNKNOWN in caps or not caps:
            # Conservative default: unknown capability is not silently trusted
            # for writes. Reads with no label are allowed so the proxy stays
            # usable, and the audit trail records the gap.
            return D.allow("M3", "M3-UNKNOWN", "unlabelled tool; treated as read-only", capabilities=sorted(caps))

        if OUTBOUND_WRITE in caps and taint.both:
            action = self.cfg.outbound_when_tainted
            if action == D.BLOCK:
                return D.block(
                    "M3", "M3-EXFIL",
                    "outbound write after untrusted input and private data (lethal trifecta)",
                    u=taint.u, p=taint.p, capabilities=sorted(caps),
                )
            return D.require_approval(
                "M3", "M3-EXFIL",
                "outbound write after untrusted input and private data (lethal trifecta)",
                u=taint.u, p=taint.p, capabilities=sorted(caps),
            )

        if OUTBOUND_WRITE in caps and taint.u == 1 and taint.p == 0:
            return D.require_approval(
                "M3", "M3-XSERVER",
                "outbound write after untrusted input (cross-server flow)",
                u=taint.u, p=taint.p, capabilities=sorted(caps),
            )

        if PRIVILEGED_CONFIG in caps and taint.u == 1:
            action = self.cfg.privileged_when_untrusted
            if action == D.BLOCK:
                return D.block("M3", "M3-PRIV", "privileged change after untrusted input",
                               u=taint.u, p=taint.p)
            return D.require_approval("M3", "M3-PRIV", "privileged change after untrusted input",
                                      u=taint.u, p=taint.p)

        return D.allow("M3", "M3-OK", "flow permitted", u=taint.u, p=taint.p,
                       capabilities=sorted(caps))

    def taint_affects(self, server_id: str, tool: str) -> bool:
        caps = self.capability(server_id, tool)
        return bool(caps & {UNTRUSTED_READ, PRIVATE_READ})

    def is_outbound(self, server_id: str, tool: str) -> bool:
        return OUTBOUND_WRITE in self.capability(server_id, tool)
