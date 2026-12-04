"""Isolated clearnet health-check decoy responder + 24/7 Render self-keepalive daemon.

Security invariants:
  - Listens on 0.0.0.0:${PORT:-10000} solely to satisfy cloud platform TCP health checks.
  - Zero imports from `app/`.
  - Zero access to `/run/model-gate/uvicorn.sock`, SQLite, PostgreSQL, or `GEMINI_API_KEY`.
  - Responds 200 OK `{"status":"ok"}` on GET/HEAD `/` and `/health`, and 404 on all other paths/methods.
  - Automatically pings `${KEEPALIVE_URL}` or `${RENDER_EXTERNAL_URL}/health` every
    `KEEPALIVE_INTERVAL_SECONDS` (default 600s / 10m) in a background daemon thread so traffic
    traverses Render's external edge router and prevents Render Free 15-minute idle spin-down.
"""

from __future__ import annotations

import os
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Mapping, Optional, Tuple

_OK_BODY = b'{"status":"ok"}'
_NOT_FOUND_BODY = b'{"error":{"message":"Not Found","type":"invalid_request_error","code":"http_404"}}'
_KEEPALIVE_USER_AGENT = "model-gate-keepalive/1.0"


def build_decoy_response(method: str, path: str) -> Tuple[int, bytes]:
    """Return (status_code, json_bytes) for an incoming clearnet decoy request."""
    clean_path = (path or "/").split("?", 1)[0].rstrip("/") or "/"
    if method.upper() in ("GET", "HEAD") and clean_path in ("/", "/health"):
        return 200, _OK_BODY
    return 404, _NOT_FOUND_BODY


def resolve_keepalive_url(env: Optional[Mapping[str, str]] = None) -> str:
    """Resolve the external clearnet keepalive target URL from KEEPALIVE_URL or RENDER_EXTERNAL_URL."""
    source = env if env is not None else os.environ
    enabled_raw = str(source.get("KEEPALIVE_ENABLED", "true")).strip().lower()
    if enabled_raw in {"0", "false", "no", "off"}:
        return ""

    explicit = str(source.get("KEEPALIVE_URL", "")).strip()
    if explicit:
        return explicit

    render_ext = str(source.get("RENDER_EXTERNAL_URL", "")).strip().rstrip("/")
    if render_ext:
        return f"{render_ext}/health"

    return ""


def resolve_keepalive_interval(
    env: Optional[Mapping[str, str]] = None, min_seconds: float = 30.0
) -> float:
    """Return the keepalive ping interval in seconds (default 600s / 10m, clamped to min_seconds)."""
    source = env if env is not None else os.environ
    raw = str(source.get("KEEPALIVE_INTERVAL_SECONDS", "600")).strip()
    try:
        parsed = float(raw)
    except ValueError:
        parsed = 600.0
    return max(min_seconds, parsed)


def ping_keepalive_once(target_url: str, timeout: float = 15.0) -> int:
    """Send a single outbound GET request to target_url; returns HTTP status code or 0 on error."""
    if not target_url or not target_url.strip():
        return 0
    req = urllib.request.Request(
        target_url.strip(),
        headers={
            "User-Agent": _KEEPALIVE_USER_AGENT,
            "Accept": "application/json",
            "Cache-Control": "no-store",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            _ = resp.read(256)
            return int(getattr(resp, "status", 200) or 200)
    except Exception:
        return 0


def start_self_keepalive_loop(
    env: Optional[Mapping[str, str]] = None,
    stop_event: Optional[threading.Event] = None,
    min_interval_seconds: float = 30.0,
) -> Optional[threading.Thread]:
    """Start the background daemon thread that pings RENDER_EXTERNAL_URL/health every 10 minutes."""
    target_url = resolve_keepalive_url(env=env)
    if not target_url:
        return None

    interval = resolve_keepalive_interval(
        env=env, min_seconds=min_interval_seconds
    )
    halt = stop_event if stop_event is not None else threading.Event()

    def _worker() -> None:
        # Initial short delay so the local decoy HTTP listener binds before the first edge ping
        if halt.wait(5.0):
            return
        while not halt.is_set():
            ping_keepalive_once(target_url)
            if halt.wait(interval):
                break

    thread = threading.Thread(
        target=_worker, name="model-gate-keepalive", daemon=True
    )
    thread.start()
    return thread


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
    """Start the background self-keepalive daemon and blocking decoy HTTP server on host:port."""
    resolved_port = (
        port
        if port is not None
        else int(os.environ.get("PORT", "10000") or "10000")
    )
    stop_event = threading.Event()
    start_self_keepalive_loop(stop_event=stop_event)
    server = HTTPServer((host, resolved_port), CloudDecoyHandler)
    try:
        server.serve_forever()
    finally:
        stop_event.set()
        server.server_close()


if __name__ == "__main__":
    run_decoy_server()
