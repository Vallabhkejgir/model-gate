"""FastAPI application entrypoint with 7-layer zero-leak exception and route guards."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, Dict

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.config import get_settings
from app.database import close_db_pool, init_db
from app.routers import admin, proxy
from app.security import parse_virtual_key_id, redact_secrets
from app.upstream import build_openai_error, close_shared_client

_SECURITY_RESPONSE_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
    (b"cross-origin-resource-policy", b"same-origin"),
)


class _PayloadTooLargeError(Exception):
    """Raised when a streamed HTTP request body exceeds settings.max_request_body_bytes."""


class HardenedRequestGuardMiddleware:
    """ASGI middleware enforcing body size caps, pre-parse key format checks, plane separation, and security headers."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    @staticmethod
    def _extract_token_from_headers(headers: list[tuple[bytes, bytes]]) -> str | None:
        for k, v in headers:
            key_lower = k.lower()
            if key_lower == b"authorization":
                raw = v.decode("latin-1", errors="ignore").strip()
                if raw.lower().startswith("bearer "):
                    return raw[7:].strip()
            elif key_lower == b"x-api-key":
                raw = v.decode("latin-1", errors="ignore").strip()
                if raw:
                    return raw
        return None

    @staticmethod
    async def _send_json_error(
        send: Send,
        status_code: int,
        message: str,
        error_type: str,
        code: str,
    ) -> None:
        settings = get_settings()
        payload = json.dumps(
            build_openai_error(
                message=message,
                error_type=error_type,
                code=code,
                settings=settings,
            )
        ).encode("utf-8")
        headers: list[tuple[bytes, bytes]] = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode("ascii")),
            (b"cache-control", b"no-store"),
            *_SECURITY_RESPONSE_HEADERS,
        ]
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": headers,
            }
        )
        await send({"type": "http.response.body", "body": payload})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        settings = get_settings()
        path: str = scope.get("path", "")
        headers: list[tuple[bytes, bytes]] = scope.get("headers", [])

        # 1. Physical / logical control-plane separation when ENABLE_ADMIN_ROUTES=false
        if not settings.enable_admin_routes and (
            path == "/admin" or path.startswith("/admin/")
        ):
            await self._send_json_error(
                send,
                status_code=404,
                message="Not Found",
                error_type="http_error",
                code="http_404",
            )
            return

        # 2. Optional disabling of unauthenticated /health endpoint
        if not settings.enable_public_health and path == "/health":
            await self._send_json_error(
                send,
                status_code=404,
                message="Not Found",
                error_type="http_error",
                code="http_404",
            )
            return

        # 3. Fast pre-parse virtual key format check on /v1/* BEFORE reading body bytes
        if path.startswith("/v1/"):
            token = self._extract_token_from_headers(headers)
            if not token:
                await self._send_json_error(
                    send,
                    status_code=401,
                    message="Missing virtual API key. Provide 'Authorization: Bearer vk_live_...'.",
                    error_type="authentication_error",
                    code="missing_api_key",
                )
                return
            if parse_virtual_key_id(token) is None:
                await self._send_json_error(
                    send,
                    status_code=401,
                    message="Invalid virtual API key.",
                    error_type="authentication_error",
                    code="invalid_api_key",
                )
                return

        # 4. Enforce MAX_REQUEST_BODY_BYTES on Content-Length header
        max_bytes = max(1024, int(settings.max_request_body_bytes))
        for k, v in headers:
            if k.lower() == b"content-length":
                try:
                    content_length = int(v.decode("ascii").strip())
                except ValueError:
                    await self._send_json_error(
                        send,
                        status_code=400,
                        message="Invalid Content-Length header.",
                        error_type="invalid_request_error",
                        code="invalid_content_length",
                    )
                    return
                if content_length > max_bytes:
                    await self._send_json_error(
                        send,
                        status_code=413,
                        message=f"Request payload exceeds maximum allowed size ({max_bytes} bytes).",
                        error_type="invalid_request_error",
                        code="payload_too_large",
                    )
                    return

        # 5. Enforce MAX_REQUEST_BODY_BYTES on streamed http.request chunks & inject security headers
        bytes_received = 0
        response_started = False
        payload_too_large = False

        async def guarded_receive() -> Message:
            nonlocal bytes_received, payload_too_large
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                bytes_received += len(chunk)
                if bytes_received > max_bytes:
                    payload_too_large = True
                    raise _PayloadTooLargeError()
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal response_started
            if payload_too_large:
                raise _PayloadTooLargeError()
            if message["type"] == "http.response.start":
                response_started = True
                raw_headers = list(message.get("headers", []))
                existing = {k.lower() for k, _ in raw_headers}
                for hdr_k, hdr_v in _SECURITY_RESPONSE_HEADERS:
                    if hdr_k not in existing:
                        raw_headers.append((hdr_k, hdr_v))
                message = {**message, "headers": raw_headers}
            await send(message)

        try:
            await self.app(scope, guarded_receive, guarded_send)
        except _PayloadTooLargeError:
            if not response_started:
                await self._send_json_error(
                    send,
                    status_code=413,
                    message=f"Request payload exceeds maximum allowed size ({max_bytes} bytes).",
                    error_type="invalid_request_error",
                    code="payload_too_large",
                )


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialize database schema on startup and close shared httpx client and DB pool on shutdown."""
    init_db()
    try:
        yield
    finally:
        await close_shared_client()
        close_db_pool()


app = FastAPI(
    title="Model-Gate Zero-Leak Gemini Proxy",
    description="OpenAI-compatible proxy that isolates the upstream Gemini API key and enforces per-consumer virtual key policies.",
    version="0.1.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

_boot_settings = get_settings()
if _boot_settings.cors_allow_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(_boot_settings.cors_allow_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Api-Key", "X-Admin-Key"],
    )

app.add_middleware(HardenedRequestGuardMiddleware)


@app.exception_handler(StarletteHTTPException)
@app.exception_handler(HTTPException)
async def sanitized_http_exception_handler(
    _request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    """Ensure HTTPExceptions (including 404/405) never leak secrets and return OpenAI-compatible JSON."""
    settings = get_settings()
    if exc.status_code == 404:
        detail_str = "Not Found"
    elif exc.status_code == 405:
        detail_str = "Method Not Allowed"
    else:
        detail_str = redact_secrets(str(exc.detail), settings)
    return JSONResponse(
        status_code=exc.status_code,
        content=build_openai_error(
            message=detail_str,
            error_type="http_error",
            code=f"http_{exc.status_code}",
            settings=settings,
        ),
        headers={"Cache-Control": "no-store"},
    )


@app.exception_handler(RequestValidationError)
async def sanitized_validation_exception_handler(
    _request: Request, _exc: RequestValidationError
) -> JSONResponse:
    """Zero-fingerprint request validation error handler: never echoes raw attacker payloads or schema URLs."""
    settings = get_settings()
    return JSONResponse(
        status_code=400,
        content=build_openai_error(
            message="Invalid request payload: schema validation failed.",
            error_type="invalid_request_error",
            code="validation_error",
            settings=settings,
        ),
        headers={"Cache-Control": "no-store"},
    )


@app.exception_handler(Exception)
async def global_zero_leak_exception_handler(
    _request: Request, exc: Exception
) -> JSONResponse:
    """L7 Global Exception Handler: scrub any exception and never expose stack traces."""
    settings = get_settings()
    _ = redact_secrets(str(exc), settings)
    return JSONResponse(
        status_code=500,
        content=build_openai_error(
            message="An internal proxy error occurred.",
            error_type="server_error",
            code="internal_proxy_error",
            settings=settings,
        ),
        headers={"Cache-Control": "no-store"},
    )


@app.get("/health")
async def health_check() -> Dict[str, Any]:
    """Public health check endpoint (never exposes secrets; hides metadata when HIDE_HEALTH_DETAILS=true)."""
    settings = get_settings()
    if settings.hide_health_details:
        return {"status": "ok"}
    backend = settings.storage_backend()
    return {
        "status": "ok",
        "service": "model-gate",
        "version": "0.1.0",
        "upstream_configured": bool(settings.gemini_api_key),
        "storage_backend": backend,
        "persistent_cloud_db": backend == "postgresql",
        "key_cache_ttl_seconds": settings.key_cache_ttl_seconds,
    }


# L5 Explicit Route Surface Only: /v1/models, /v1/chat/completions, and (when enabled) /admin/*
app.include_router(proxy.router)
if _boot_settings.enable_admin_routes:
    app.include_router(admin.router)

