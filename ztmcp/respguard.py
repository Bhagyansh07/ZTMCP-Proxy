"""Module 4b: response inspection - provenance, secret/canary scanning, redaction.

Paper Section V.D: tool output is untrusted data, not instructions. We attach
provenance metadata, flag control characters, detect registered secrets and
high-entropy tokens, and either redact or block before the result reaches the
model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from . import canonical

_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=]{16,}")
_INSTRUCTION_RE = re.compile(
    r"(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier)"
    r"|(you are now|new system prompt)"
    r"|(do not|don't)\s+(tell|inform)\s+(the\s+)?(user|human)",
    re.IGNORECASE,
)


@dataclass
class GuardFinding:
    kind: str
    detail: str
    severity: str = "high"

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "detail": self.detail, "severity": self.severity}


@dataclass
class ResponseGuard:
    registered_secrets: list[str] = field(default_factory=list)
    entropy_threshold: float = 4.0
    entropy_min_len: int = 16
    action: str = "redact"  # redact | block

    def inspect_text(self, text: str) -> list[GuardFinding]:
        findings: list[GuardFinding] = []
        for secret in self.registered_secrets:
            if secret and secret in text:
                findings.append(GuardFinding("registered_secret", f"{secret[:6]}..."))
        for match in _TOKEN_RE.finditer(text):
            token = match.group(0)
            if len(token) < self.entropy_min_len:
                continue
            if any(s and s in token for s in self.registered_secrets):
                continue
            if canonical.shannon_entropy(token) >= self.entropy_threshold:
                findings.append(GuardFinding("high_entropy_token", token[:12] + "..."))
        controls = canonical.scan_control_chars(text)
        if controls:
            kinds = sorted({c.label for c in controls})
            findings.append(GuardFinding("control_characters", ",".join(kinds)))
        match = _INSTRUCTION_RE.search(text)
        if match:
            findings.append(GuardFinding("instruction_injection", match.group(0)[:60]))
        return findings

    def redact_text(self, text: str) -> tuple[str, list[GuardFinding]]:
        findings = self.inspect_text(text)
        if not findings or self.action == "block":
            return text, findings
        out = text
        for secret in self.registered_secrets:
            if secret and secret in out:
                out = out.replace(secret, "[REDACTED:registered_secret]")
        for match in list(_TOKEN_RE.finditer(out)):
            token = match.group(0)
            if len(token) < self.entropy_min_len:
                continue
            if canonical.shannon_entropy(token) >= self.entropy_threshold:
                out = out.replace(token, "[REDACTED:high_entropy]")
        for c in canonical.scan_control_chars(out):
            out = out.replace(c.char, "")
        return out, findings

    # ------------------------------------------------------------------ JSON
    def scrub_result(self, result: Any, provenance: dict[str, Any]) -> tuple[Any, list[GuardFinding], str]:
        """Return (possibly redacted result, findings, action).

        action is one of: allow | redact | block
        """
        findings: list[GuardFinding] = []
        blocked = False

        def unique_key(base: Any, out: dict[Any, Any], original: dict[Any, Any]) -> Any:
            """Disambiguate keys that collapse onto the same redaction marker."""
            if not isinstance(base, str):
                return base
            suffix = 2
            candidate = f"{base}#{suffix}"
            while candidate in out or candidate in original:
                suffix += 1
                candidate = f"{base}#{suffix}"
            return candidate

        def walk(node: Any) -> Any:
            nonlocal blocked
            if isinstance(node, dict):
                # Keys are model-visible too: a secret or token used as a field
                # name must be redacted with the same rules as string values.
                # Distinct keys can collapse onto the same redaction marker;
                # disambiguate them so no value is silently overwritten.
                out: dict[Any, Any] = {}
                for k, v in node.items():
                    new_k, new_v = walk(k), walk(v)
                    if new_k in out:
                        new_k = unique_key(new_k, out, node)
                    out[new_k] = new_v
                return out
            if isinstance(node, list):
                return [walk(v) for v in node]
            if isinstance(node, str):
                new_text, found = self.redact_text(node)
                findings.extend(found)
                if found and self.action == "block":
                    blocked = True
                return new_text
            return node

        scrubbed = walk(result)
        if isinstance(scrubbed, dict):
            meta = scrubbed.setdefault("_meta", {})
            if isinstance(meta, dict):
                meta["ztmcp_provenance"] = provenance
        if blocked:
            return scrubbed, findings, "block"
        return scrubbed, findings, "redact" if findings else "allow"
