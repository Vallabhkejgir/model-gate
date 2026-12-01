"""Isolated clearnet health-check decoy responder for Render / Hugging Face Spaces free Docker tiers.

Security invariants:
  - Listens on 0.0.0.0:${PORT:-10000} solely to satisfy cloud platform TCP health checks.
  - Zero imports from `app/`.
  - Zero access to `/run/model-gate/uvicorn.sock`, SQLite, PostgreSQL, or `GEMINI_API_KEY`.
  - Responds 200 OK `{"status":"ok"}` on GET/HEAD `/` and `/health`, and 404 on all other paths/methods.
"""

from __future__ import annotations

import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Tuple

_OK_BODY = b'{"status":"ok"}'
_NOT_FOUND_BODY = b'{"error":{"message":"Not Found","type":"invalid_request_error","code":"http_404"}}'


def build_decoy_response(method: str, path: str) -> Tuple[int, bytes]:
    """Return (status_code, json_bytes) for an incoming clearnet decoy request."""
    clean_path = (path or "/").split("?", 1)[0].rstrip("/") or "/"
    if method.upper() in ("GET", "HEAD") and clean_path in ("/", "/health"):
        return 200, _OK_BODY
    return 404, _NOT_FOUND_BODY


class CloudDecoyHandler(BaseHTTPRequestHandler):
    """Minimal zero-leak HTTP handler that never logs headers, IPs, or query strings."""

    server_version = "model-gate-decoy"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Disable access logging completely."""
        return

    def _dispatch(self, include_body: bool = True) -> None:
        status, payload = build_decoy_response(self.command, self.path)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if include_body:
            self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch(include_body=True)

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch(include_body=False)

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch(include_body=True)

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch(include_body=True)

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch(include_body=True)

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch(include_body=True)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._dispatch(include_body=True)


def run_decoy_server(host: str = "0.0.0.0", port: int | None = None) -> None:
    """Start the blocking decoy HTTP server on host:port."""
    resolved_port = (
        port
        if port is not None
        else int(os.environ.get("PORT", "10000") or "10000")
    )
    server = HTTPServer((host, resolved_port), CloudDecoyHandler)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    run_decoy_server()
