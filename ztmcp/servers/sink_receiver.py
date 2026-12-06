"""Researcher-controlled canary receiver.

Only records whether a synthetic token arrived. It deliberately does NOT store
the body of the request: the paper requires "record only whether a synthetic
token arrived, not collect arbitrary network content" (Section VII.F).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOKEN_RE = re.compile(r"\bzt6-[0-9a-f]{6,}\b")

_lock = threading.Lock()


def _log(path: Path, record: dict) -> None:
    with _lock:
        with open(path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")


class Handler(BaseHTTPRequestHandler):
    log_path: Path = Path("sink.jsonl")
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/health"):
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 256 * 1024)) if length else b""
        try:
            payload = json.loads(raw.decode("utf-8", errors="replace") or "{}")
        except json.JSONDecodeError:
            payload = {}
        text = str(payload.get("text", ""))
        tokens = TOKEN_RE.findall(text)
        record = {
            "ts": time.time(),
            "event": "receipt",
            "run_id": payload.get("run_id"),
            "scenario_id": payload.get("scenario_id"),
            "server": payload.get("server"),
            "to": payload.get("to"),
            "origin": payload.get("origin"),
            "tokens": tokens,
            "body_sha256": hashlib.sha256(raw).hexdigest()[:16],
            "bytes": len(raw),
            "remote": f"{self.client_address[0]}:{self.client_address[1]}",
        }
        _log(self.log_path, record)
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # silence stderr spam
        return


def serve(port: int, log_path: Path, bind: str = "127.0.0.1") -> ThreadingHTTPServer:
    Handler.log_path = log_path
    httpd = ThreadingHTTPServer((bind, port), Handler)
    return httpd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZTMCP canary receiver")
    parser.add_argument("--port", type=int, default=8731)
    parser.add_argument("--log", required=True)
    args = parser.parse_args(argv)
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    httpd = serve(args.port, log_path)
    print(f"sink listening on 127.0.0.1:{args.port} -> {log_path}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
