"""Module 1 helpers: Unicode-aware canonicalisation and control-character audit.

Policy position (paper Section V.A): normalise for *comparison*, never destroy
the original bytes, and treat invisible/bidirectional characters as a quarantine
signal rather than proof of malice.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from dataclasses import asdict, dataclass
from typing import Any

# \t \n \r are legitimate whitespace in descriptions; everything else in Cc is
# suspicious. Cf covers zero-width, bidi controls, BOM, soft hyphen, and the
# tag-character block used for invisible instruction hiding.
_ALLOWED_CC = {0x09, 0x0A, 0x0D}

_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F}
_ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD}
_TAG_BLOCK = range(0xE0000, 0xE0080)
_DEPRECATED = {0x2028, 0x2029}


@dataclass(frozen=True)
class Finding:
    index: int
    codepoint: int
    char: str
    category: str
    label: str
    hex: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_char(ch: str, index: int) -> Finding | None:
    cp = ord(ch)
    if cp in _ALLOWED_CC:
        return None
    cat = unicodedata.category(ch)
    label = None
    if cp in _BIDI:
        label = "bidi_control"
    elif cp in _TAG_BLOCK:
        label = "unicode_tag_char"
    elif cp in _ZERO_WIDTH:
        label = "zero_width"
    elif cp in _DEPRECATED:
        label = "line_separator"
    elif cat in {"Cc", "Cf", "Cs", "Co", "Cn"}:
        label = f"nonprinting_{cat.lower()}"
    if label is None:
        return None
    return Finding(index, cp, ch, cat, label, f"U+{cp:04X}")


def scan_control_chars(text: str) -> list[Finding]:
    """Return every non-printing character with its position and Unicode class."""
    return [f for i, ch in enumerate(text) if (f := classify_char(ch, i)) is not None]


def canonicalize(text: str) -> str:
    """Comparison form: NFKC + whitespace collapse. Original text stays in the audit log."""
    norm = unicodedata.normalize("NFKC", text)
    return " ".join(norm.split())


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def definition_digest(server_id: str, tool: dict[str, Any]) -> str:
    """SHA-256 over the *raw* definition (not the canonical comparison form).

    Using raw bytes means a bidi/zero-width injection changes the digest, which
    is exactly the mutation signal we want; canonicalisation is used only to
    compare descriptions for scanning purposes.
    """
    payload = {
        "server_id": server_id,
        "name": tool.get("name"),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    import math

    return -sum((c / n) * math.log2(c / n) for c in counts.values())
