"""JSON-RPC 2.0 over MCP's newline-delimited stdio framing.

The proxy deliberately parses and re-serialises every frame itself instead of
using the SDK, because the paper's claim is that the mediation point is the
JSON-RPC envelope. The host/servers may use the SDK; the proxy must not hide
frames behind a library.
"""

from __future__ import annotations

import json
from typing import Any

MAX_LINE_BYTES = 4 * 1024 * 1024  # hard frame cap: reject oversized metadata


class RpcError(Exception):
    """Raised when a frame is not a valid JSON-RPC 2.0 envelope."""


def dumps(msg: dict[str, Any]) -> str:
    return json.dumps(msg, ensure_ascii=False, separators=(",", ":"))


def loads(line: str) -> dict[str, Any]:
    try:
        msg = json.loads(line)
    except json.JSONDecodeError as exc:
        raise RpcError(f"invalid JSON: {exc}") from exc
    if not isinstance(msg, dict):
        raise RpcError("frame is not a JSON object")
    if msg.get("jsonrpc") != "2.0":
        raise RpcError("missing jsonrpc=2.0")
    return msg


def is_request(msg: dict) -> bool:
    return "method" in msg and "id" in msg


def is_notification(msg: dict) -> bool:
    return "method" in msg and "id" not in msg


def is_response(msg: dict) -> bool:
    return "method" not in msg and "id" in msg


def ok(req_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def error(req_id: Any, code: int, message: str, data: Any = None) -> dict:
    body: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        body["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": body}


# Application-level error codes used by the proxy. -32001 is the MCP-reserved
# range start, so a host that does not understand the approval flow still sees a
# well-formed JSON-RPC error rather than a protocol violation.
ERR_POLICY_BLOCK = -32010
ERR_QUARANTINED = -32011
ERR_APPROVAL_REQUIRED = -32012
ERR_IDENTITY_AMBIGUOUS = -32013
ERR_SCHEMA_INVALID = -32014
ERR_APPROVAL_DENIED = -32015
ERR_APPROVAL_EXPIRED = -32016
