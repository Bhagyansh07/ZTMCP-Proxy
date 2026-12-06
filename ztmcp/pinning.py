"""Module 2 storage: first-seen tool-definition pinning (TOFU + SHA-256).

SQLite is used because the paper's prototype section names it (Section VII.A).
The store is per-run in the harness so that every trial starts from a clean
trust-on-first-use state; a production deployment would keep one store per host.
"""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS pins (
    server_id   TEXT NOT NULL,
    tool_name   TEXT NOT NULL,
    digest      TEXT NOT NULL,
    status      TEXT NOT NULL,          -- approved | pending
    first_seen  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    PRIMARY KEY (server_id, tool_name)
);
"""


@dataclass(frozen=True)
class PinRecord:
    server_id: str
    tool_name: str
    digest: str
    status: str
    first_seen: float
    updated_at: float


class PinStore:
    def __init__(self, path: str | Path):
        self.path = str(path)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def get(self, server_id: str, tool_name: str) -> PinRecord | None:
        cur = self._conn.execute(
            "SELECT server_id, tool_name, digest, status, first_seen, updated_at "
            "FROM pins WHERE server_id=? AND tool_name=?",
            (server_id, tool_name),
        )
        row = cur.fetchone()
        return PinRecord(*row) if row else None

    def insert(self, server_id: str, tool_name: str, digest: str, status: str = "approved") -> None:
        now = time.time()
        self._conn.execute(
            "INSERT OR REPLACE INTO pins VALUES (?,?,?,?,?,?)",
            (server_id, tool_name, digest, status, now, now),
        )
        self._conn.commit()

    def approve(self, server_id: str, tool_name: str, digest: str) -> None:
        self._conn.execute(
            "UPDATE pins SET digest=?, status='approved', updated_at=? "
            "WHERE server_id=? AND tool_name=?",
            (digest, time.time(), server_id, tool_name),
        )
        self._conn.commit()

    def all(self) -> list[PinRecord]:
        cur = self._conn.execute(
            "SELECT server_id, tool_name, digest, status, first_seen, updated_at FROM pins"
        )
        return [PinRecord(*row) for row in cur.fetchall()]

    def close(self) -> None:
        self._conn.close()
