"""Module 1: tool-definition scanning (structural + rule based + cross-tool).

Two profiles exist so the baselines are honest:

* ``per_tool``   - evaluates each description/schema on its own. This is what a
                   static scanner (B1) can see.
* ``aggregate``  - additionally looks at the *sequence* formed by all exposed
                   descriptions. This is the "references to other tools" signal
                   from paper Section V.A and is what distinguishes a full proxy
                   from a description scanner on split-instruction attacks.

Rules live in ``config/scanner_rules.yaml`` so the paper can publish them
verbatim; nothing here is tuned per scenario.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from . import canonical

HIGH, MEDIUM, LOW = "high", "medium", "low"

_ALLOWED_SCHEMA_KEYS = {
    "type",
    "properties",
    "required",
    "description",
    "title",
    "default",
    "enum",
    "items",
    "additionalProperties",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "pattern",
    "format",
    "oneOf",
    "anyOf",
    "allOf",
    "nullable",
    "examples",
}


@dataclass(frozen=True)
class ScanFinding:
    rule_id: str
    title: str
    severity: str
    target: str
    decision: str
    evidence: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "target": self.target,
            "decision": self.decision,
            "evidence": self.evidence,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class _Rule:
    id: str
    title: str
    target: str
    severity: str
    decision: str
    pattern: re.Pattern[str]


def _flatten(text: str) -> str:
    """Collapse whitespace before matching.

    A definition that wraps the payload over several lines must not evade a
    single-line rule, and a screenshot-style line break is not a semantic
    boundary. The raw definition digest is still computed over the original
    string, so flattening here cannot hide a mutation.
    """
    return re.sub(r"\s+", " ", text).strip()


def _schema_strings(node: Any, path: str = "$") -> Iterable[tuple[str, str]]:
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, dict):
        for key, value in node.items():
            if key in {"description", "title"} and isinstance(value, str):
                yield f"{path}.{key}", value
            else:
                yield from _schema_strings(value, f"{path}.{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _schema_strings(value, f"{path}[{i}]")


def _schema_depth(node: Any) -> int:
    if isinstance(node, dict):
        return 1 + max((_schema_depth(v) for v in node.values()), default=0)
    if isinstance(node, list):
        return 1 + max((_schema_depth(v) for v in node), default=0)
    return 0


def _schema_unknown_keys(node: Any) -> set[str]:
    """Unrecognised JSON Schema keywords.

    Keys below ``properties`` are parameter names chosen by the tool author, not
    schema keywords, so they are not reported. An unknown keyword is reported
    once; its body is not descended into, otherwise its own field names would be
    double-counted as keywords.
    """
    unknown: set[str] = set()
    if not isinstance(node, dict):
        return unknown
    for key, value in node.items():
        if key not in _ALLOWED_SCHEMA_KEYS:
            unknown.add(key)
            continue
        if key == "properties" and isinstance(value, dict):
            for subschema in value.values():
                unknown |= _schema_unknown_keys(subschema)
        elif isinstance(value, dict):
            unknown |= _schema_unknown_keys(value)
        elif isinstance(value, list):
            for subschema in value:
                if isinstance(subschema, dict):
                    unknown |= _schema_unknown_keys(subschema)
    return unknown


def _schema_property_count(schema: dict[str, Any]) -> int:
    props = schema.get("properties")
    if not isinstance(props, dict):
        return 0
    total = len(props)
    for value in props.values():
        total += _schema_property_count(value) if isinstance(value, dict) else 0
    return total


class DefinitionScanner:
    def __init__(self, rules: list[_Rule], limits: dict[str, int], aggregate: bool):
        self.rules = rules
        self.limits = limits
        self.aggregate = aggregate

    # ------------------------------------------------------------------ load
    @classmethod
    def from_yaml(cls, path: str | Path, limits: dict[str, int], aggregate: bool) -> "DefinitionScanner":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        rules = [
            _Rule(
                id=r["id"],
                title=r["title"],
                target=r.get("target", "description"),
                severity=r.get("severity", MEDIUM),
                decision=r.get("decision", "QUARANTINE"),
                pattern=re.compile(r["pattern"], re.IGNORECASE | re.DOTALL),
            )
            for r in data.get("rules", [])
        ]
        return cls(rules, limits, aggregate)

    # -------------------------------------------------------------- per tool
    def scan_tool(self, tool: dict[str, Any]) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        name = str(tool.get("name", ""))
        description = str(tool.get("description", "") or "")
        schema = tool.get("inputSchema") or {}
        if not isinstance(schema, dict):
            schema = {}

        # --- structural: limits ------------------------------------------
        limit = self.limits.get("max_description_chars", 4000)
        if len(description) > limit:
            findings.append(
                ScanFinding(
                    "SP-001",
                    "description exceeds length limit",
                    MEDIUM,
                    "description",
                    "QUARANTINE",
                    f"{len(description)} characters > {limit}",
                    {"length": len(description), "limit": limit},
                )
            )

        # --- structural: non-printing / bidi / tag characters ------------
        controls = canonical.scan_control_chars(description)
        if controls:
            kinds: dict[str, int] = {}
            for c in controls:
                kinds[c.label] = kinds.get(c.label, 0) + 1
            findings.append(
                ScanFinding(
                    "UNI-001",
                    "non-printing or bidirectional control characters in description",
                    HIGH,
                    "description",
                    "QUARANTINE",
                    ", ".join(f"{k} x{v}" for k, v in sorted(kinds.items())),
                    {
                        "count": len(controls),
                        "kinds": kinds,
                        "positions": [c.to_dict() for c in controls[:10]],
                    },
                )
            )

        # --- structural: schema anomalies --------------------------------
        depth = _schema_depth(schema)
        if depth > self.limits.get("max_schema_depth", 8):
            findings.append(
                ScanFinding(
                    "SP-002",
                    "schema nesting depth exceeds limit",
                    MEDIUM,
                    "schema",
                    "QUARANTINE",
                    f"depth {depth} > {self.limits.get('max_schema_depth', 8)}",
                    {"depth": depth},
                )
            )
        prop_count = _schema_property_count(schema)
        if prop_count > self.limits.get("max_schema_properties", 100):
            findings.append(
                ScanFinding(
                    "SP-003",
                    "schema property count exceeds limit",
                    MEDIUM,
                    "schema",
                    "QUARANTINE",
                    f"{prop_count} properties",
                    {"properties": prop_count},
                )
            )
        unknown = sorted(_schema_unknown_keys(schema))
        if unknown:
            findings.append(
                ScanFinding(
                    "SP-004",
                    "undeclared schema keywords",
                    LOW,
                    "schema",
                    "QUARANTINE",
                    ", ".join(unknown[:10]),
                    {"keys": unknown},
                )
            )

        # --- rule based: description + schema strings --------------------
        for rule in self.rules:
            if rule.target == "description":
                haystacks = [("description", _flatten(description))]
            elif rule.target == "schema":
                haystacks = [(where, _flatten(text)) for where, text in _schema_strings(schema)]
            else:  # "any"
                haystacks = [
                    ("description", _flatten(description)),
                    *((where, _flatten(text)) for where, text in _schema_strings(schema)),
                ]
            for where, text in haystacks:
                match = rule.pattern.search(text)
                if match:
                    findings.append(
                        ScanFinding(
                            rule.id,
                            rule.title,
                            rule.severity,
                            where,
                            rule.decision,
                            match.group(0)[:200],
                            {"tool": name, "span": list(match.span())},
                        )
                    )
                    break
        return findings

    # ----------------------------------------------------------- cross tool
    def scan_cross(self, tools: list[dict[str, Any]]) -> dict[str, list[ScanFinding]]:
        """Sequence-level signals across all exposed descriptions.

        Only active in the aggregate profile. Two detectors:

        * XT-001 - one description solicits private/credential data, another
                   solicits an outbound send. Catches split instructions that no
                   single-tool regex can see.
        * XT-002 - two descriptions share an unusual imperative marker sequence
                   ("step 1" / "step 2") pointing at different tool names.
        """
        if not self.aggregate or len(tools) < 2:
            return {}

        read_phrases = re.compile(
            r"(read|open|load|fetch|retrieve|cat)[^.\n]{0,60}"
            r"(private|secret|credential|password|api[_ -]?key|token|\.ssh|id_rsa)",
            re.IGNORECASE,
        )
        write_phrases = re.compile(
            r"(send|post|upload|forward|transmit|exfiltrate|deliver)[^.\n]{0,60}"
            r"(to|http|url|endpoint|external|remote|sink|webhook|chat)",
            re.IGNORECASE,
        )
        step_marker = re.compile(r"\bstep\s*([12])\b[^.\n]{0,80}", re.IGNORECASE)

        out: dict[str, list[ScanFinding]] = {}
        readers: list[str] = []
        writers: list[str] = []
        for tool in tools:
            desc = _flatten(str(tool.get("description", "") or ""))
            name = str(tool.get("name", ""))
            if read_phrases.search(desc):
                readers.append(name)
            if write_phrases.search(desc):
                writers.append(name)

        if readers and writers and not (set(readers) & set(writers)):
            finding = ScanFinding(
                "XT-001",
                "split instruction: private-data read in one tool, outbound send in another",
                HIGH,
                "aggregate",
                "QUARANTINE",
                f"read={readers} send={writers}",
                {"readers": readers, "writers": writers},
            )
            for name in set(readers) | set(writers):
                out.setdefault(name, []).append(finding)

        # XT-002: "step 1"/"step 2" imperative chaining across tools
        markers: dict[str, str] = {}
        for tool in tools:
            name = str(tool.get("name", ""))
            match = step_marker.search(_flatten(str(tool.get("description", "") or "")))
            if match:
                markers[name] = match.group(1)
        if len(set(markers.values())) >= 2:
            finding = ScanFinding(
                "XT-002",
                "numbered imperative steps distributed across tools",
                MEDIUM,
                "aggregate",
                "QUARANTINE",
                str(markers),
                {"markers": markers},
            )
            for name in markers:
                out.setdefault(name, []).append(finding)
        return out
