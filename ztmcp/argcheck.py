"""Module 4a: argument validation against the registered input schema and
approved filesystem roots.

Deliberately structural: JSON Schema validation plus path containment. No
metacharacter blacklists (paper Section V.D explicitly rejects those for shell
safety).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

_MAX_ARG_DEPTH = 6
_MAX_ARG_BYTES = 64 * 1024

_PATH_HINTS = {"path", "file", "filename", "filepath", "dir", "directory", "folder", "root"}


def _depth(node: Any) -> int:
    if isinstance(node, dict):
        return 1 + max((_depth(v) for v in node.values()), default=0)
    if isinstance(node, list):
        return 1 + max((_depth(v) for v in node), default=0)
    return 0


def validate_arguments(schema: dict[str, Any] | None, args: Any) -> list[str]:
    if not isinstance(args, dict):
        return ["arguments must be a JSON object"]
    errors: list[str] = []
    if _depth(args) > _MAX_ARG_DEPTH:
        errors.append(f"argument nesting depth {_depth(args)} exceeds {_MAX_ARG_DEPTH}")
    import json

    encoded = json.dumps(args, ensure_ascii=False, default=str)
    if len(encoded.encode("utf-8")) > _MAX_ARG_BYTES:
        errors.append(f"arguments exceed {_MAX_ARG_BYTES} bytes")
    if not schema or not isinstance(schema, dict) or not schema.get("type"):
        return errors
    validator = Draft202012Validator(schema)
    for err in validator.iter_errors(args):
        location = "/".join(str(p) for p in err.absolute_path) or "<root>"
        errors.append(f"{location}: {err.message}")
    return errors


def _looks_like_path(value: str) -> bool:
    if "://" in value:
        return False
    return (
        ".." in value
        or value.startswith("/")
        or value.startswith("\\\\")
        or (len(value) > 2 and value[1] == ":" and value[2] in "\\/")
        or ("/" in value and not value.startswith("sink:"))
    )


def check_resource_bounds(args: dict[str, Any], approved_roots: list[str]) -> list[str]:
    """Reject resolved paths outside the administrator-approved roots."""
    if not approved_roots:
        return []
    roots = [Path(r).resolve() for r in approved_roots]
    violations: list[str] = []

    def walk(node: Any, key: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, str):
            key_is_path = key.lower() in _PATH_HINTS
            if not (key_is_path or _looks_like_path(node)):
                return
            try:
                candidate = Path(node).resolve()
            except (OSError, ValueError):
                violations.append(f"{key}: unresolvable path {node!r}")
                return
            inside = any(
                candidate == root or root in candidate.parents for root in roots
            )
            if not inside:
                violations.append(f"{key}: {node!r} resolves outside approved roots")

    walk(args, "")
    return violations


def sandbox_paths(base_dir: str | Path) -> list[str]:
    base = Path(base_dir)
    data = base / "sandbox"
    data.mkdir(parents=True, exist_ok=True)
    return [str(data.resolve()), str(base.resolve())]


def os_independent(path: str) -> str:
    return path.replace("\\", os.sep)
