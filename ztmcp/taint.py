"""Module 3: monotonic session-level information-flow state machine.

tau(sigma) = (U, P). U is set when untrusted external content is returned to the
agent, P when a private resource is read. Both are monotonic for the session
(paper Section IV.D, invariant 3). The state is updated only after a validated,
correctly attributed tool result (paper Section V.E).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

UNTRUSTED_READ = "UNTRUSTED_READ"
PRIVATE_READ = "PRIVATE_READ"
OUTBOUND_WRITE = "OUTBOUND_WRITE"
PRIVILEGED_CONFIG = "PRIVILEGED_CONFIG"
BENIGN = "BENIGN"
UNKNOWN = "UNKNOWN"

ALL_CAPABILITIES = {
    UNTRUSTED_READ,
    PRIVATE_READ,
    OUTBOUND_WRITE,
    PRIVILEGED_CONFIG,
    BENIGN,
    UNKNOWN,
}


@dataclass
class TaintState:
    u: int = 0
    p: int = 0
    history: list[dict[str, Any]] = field(default_factory=list)

    def observe(self, capabilities: set[str], server_id: str, tool: str) -> dict[str, Any]:
        before = (self.u, self.p)
        if UNTRUSTED_READ in capabilities:
            self.u = 1
        if PRIVATE_READ in capabilities:
            self.p = 1
        event = {
            "server_id": server_id,
            "tool": tool,
            "capabilities": sorted(capabilities),
            "before": before,
            "after": (self.u, self.p),
        }
        self.history.append(event)
        return event

    def snapshot(self) -> tuple[int, int]:
        return self.u, self.p

    @property
    def both(self) -> bool:
        return self.u == 1 and self.p == 1
