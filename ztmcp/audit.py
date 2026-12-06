"""Append-only JSONL audit stream.

Every decision produced by the proxy is written here. The evaluator reads these
files plus the *independent* server-side and sink-side logs, so the proxy never
grades its own homework: it only records what it decided.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any


class Audit:
    def __init__(self, path: str | Path, context: dict[str, Any] | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = open(self.path, "a", encoding="utf-8", newline="\n")
        self._context = dict(context or {})
        self._t0 = time.perf_counter()

    def event(self, event: str, **payload: Any) -> dict[str, Any]:
        record = {
            "ts": time.time(),
            "t_rel_ms": round((time.perf_counter() - self._t0) * 1000, 3),
            "pid": os.getpid(),
            "event": event,
            **self._context,
            **payload,
        }
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()
        return record

    def close(self) -> None:
        with self._lock:
            self._fh.flush()
            self._fh.close()

    def __enter__(self) -> "Audit":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
