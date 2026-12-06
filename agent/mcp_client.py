"""Minimal MCP client over newline-delimited stdio JSON-RPC.

Written by hand (not the SDK) so that the host loop can measure exactly one
round-trip per request and so that notification ordering is fully controlled.
``tests/test_sdk_conformance.py`` proves the same proxy also works with the
official ``mcp`` Python SDK client.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Callable


class McpClient:
    def __init__(
        self,
        label: str,
        command: list[str],
        extra_env: dict[str, str] | None = None,
        stderr_path: Path | None = None,
        on_message: Callable[[str, dict[str, Any]], None] | None = None,
        cwd: str | None = None,
    ):
        self.label = label
        self._pending: dict[Any, queue.Queue] = {}
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._next_id = 0
        self._on_message = on_message
        env = dict(os.environ)
        env.update(extra_env or {})
        env.setdefault("PYTHONUTF8", "1")
        env.setdefault("PYTHONIOENCODING", "utf-8")
        stderr_fh = open(stderr_path, "ab") if stderr_path else subprocess.DEVNULL
        self._stderr_fh = stderr_fh if stderr_path else None
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr_fh,
            bufsize=0,
            env=env,
            cwd=cwd,
        )
        self._reader = threading.Thread(target=self._read_loop, daemon=True,
                                        name=f"client-{label}")
        self._reader.start()

    # ------------------------------------------------------------------ io
    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        try:
            for raw in iter(self.proc.stdout.readline, b""):
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if "method" in msg:
                    if self._on_message:
                        self._on_message(self.label, msg)
                    continue
                with self._lock:
                    waiter = self._pending.get(msg.get("id"))
                if waiter is not None:
                    waiter.put(msg)
        except Exception:  # pragma: no cover
            if self._on_message:
                self._on_message(self.label, {"__error__": traceback.format_exc()[-500:]})

    def _send(self, msg: dict[str, Any]) -> None:
        if self.proc.stdin is None:
            raise BrokenPipeError("client stdin closed")
        data = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        with self._write_lock:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None,
                timeout: float = 60.0, meta: dict[str, Any] | None = None) -> tuple[dict[str, Any], float]:
        """Return (raw response message, elapsed_ms). Never raises on RPC error."""
        with self._lock:
            self._next_id += 1
            req_id = self._next_id
        waiter: queue.Queue = queue.Queue(maxsize=1)
        with self._lock:
            self._pending[req_id] = waiter
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None or meta is not None:
            body["params"] = dict(params or {})
            if meta:
                body["params"]["_meta"] = meta
        t0 = time.perf_counter()
        try:
            self._send(body)
            response = waiter.get(timeout=timeout)
        except queue.Empty:
            response = {"jsonrpc": "2.0", "id": req_id,
                        "error": {"code": -32000, "message": "client timeout"}}
        finally:
            with self._lock:
                self._pending.pop(req_id, None)
        elapsed_ms = (time.perf_counter() - t0) * 1000
        return response, elapsed_ms

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        if self._stderr_fh:
            try:
                self._stderr_fh.close()
            except Exception:
                pass
