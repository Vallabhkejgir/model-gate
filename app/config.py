"""Configuration loader and validated settings for Model-Gate."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict

from dotenv import load_dotenv

load_dotenv()

DEFAULT_MODEL_MAP: Dict[str, str] = {
    "limited-default": "gemini-4-argon",
    "gemini-flash-lite": "gemini-flash-lite-latest",
    "gemini-flash": "gemini-flash-latest",
}


def _parse_model_map(raw: str | None) -> Dict[str, str]:
    if not raw or not raw.strip():
        return dict(DEFAULT_MODEL_MAP)
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and all(
            isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()
        ):
            return parsed
    except json.JSONDecodeError:
        pass
    return dict(DEFAULT_MODEL_MAP)


def _normalize_database_url(raw: str | None) -> str:
    """Normalize postgres:// URLs (from Render/Neon/Supabase) to standard postgresql://."""
    if not raw:
        return ""
    cleaned = raw.strip()
    if cleaned.startswith("postgres://"):
        return "postgresql://" + cleaned[len("postgres://") :]
    return cleaned


def _normalize_upstream_base_url(raw: str | None) -> str:
    """Normalize UPSTREAM_BASE_URL to prevent common copy-paste 404s on Render."""
    default_url = "https://generativelanguage.googleapis.com/v1beta/openai"
    if not raw or not raw.strip():
        return default_url
    cleaned = raw.strip().rstrip("/")
    if cleaned.endswith("/chat/completions"):
        cleaned = cleaned[: -len("/chat/completions")].rstrip("/")
    lower = cleaned.lower()
    if lower == "https://generativelanguage.googleapis.com":
        return default_url
    if lower in {
        "https://generativelanguage.googleapis.com/v1beta",
        "https://generativelanguage.googleapis.com/v1",
    }:
        return f"{cleaned}/openai"
    return cleaned or default_url


def _parse_bool(raw: str | None, default: bool) -> bool:
    """Parse boolean environment variable string."""
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_cors_origins(raw: str | None) -> tuple[str, ...]:
    """Parse comma-separated CORS origins; 'none' or empty disables wildcard CORS."""
    if raw is None:
        return ("*",)
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() in {"none", "false", "off", "[]"}:
        return ()
    return tuple(item.strip() for item in cleaned.split(",") if item.strip())


@dataclass
class Settings:
    """Application settings loaded from environment variables."""

    gemini_api_key: str = field(
        default_factory=lambda: os.environ.get("GEMINI_API_KEY", "").strip()
    )
    upstream_base_url: str = field(
        default_factory=lambda: _normalize_upstream_base_url(
            os.environ.get(
                "UPSTREAM_BASE_URL",
                "https://generativelanguage.googleapis.com/v1beta/openai",
            )
        )
    )
    admin_master_key: str = field(
        default_factory=lambda: os.environ.get(
            "ADMIN_MASTER_KEY", "dev-admin-master-key-change-me"
        ).strip()
    )
    key_hash_pepper: str = field(
        default_factory=lambda: os.environ.get(
            "KEY_HASH_PEPPER", "dev-key-hash-pepper-change-me"
        ).strip()
    )
    default_limited_model: str = field(
        default_factory=lambda: os.environ.get(
            "DEFAULT_LIMITED_MODEL", "limited-default"
        ).strip()
    )
    model_map: Dict[str, str] = field(
        default_factory=lambda: _parse_model_map(os.environ.get("MODEL_MAP"))
    )
    database_url: str = field(
        default_factory=lambda: _normalize_database_url(
            os.environ.get("DATABASE_URL", "")
        )
    )
    database_path: str = field(
        default_factory=lambda: os.environ.get("DATABASE_PATH", "model_gate.db").strip()
    )
    key_cache_ttl_seconds: float = field(
        default_factory=lambda: float(
            os.environ.get("KEY_CACHE_TTL_SECONDS", "30.0")
        )
    )
    max_usage_log_rows: int = field(
        default_factory=lambda: int(
            os.environ.get("MAX_USAGE_LOG_ROWS", "5000")
        )
    )
    bootstrap_key_records: str = field(
        default_factory=lambda: os.environ.get("BOOTSTRAP_KEY_RECORDS", "").strip()
    )
    bootstrap_virtual_key: str = field(
        default_factory=lambda: os.environ.get("BOOTSTRAP_VIRTUAL_KEY", "").strip()
    )
    bootstrap_key_name: str = field(
        default_factory=lambda: os.environ.get(
            "BOOTSTRAP_KEY_NAME", "render-client"
        ).strip()
        or "render-client"
    )
    bootstrap_key_models: str = field(
        default_factory=lambda: os.environ.get(
            "BOOTSTRAP_KEY_MODELS", "limited-default,gemini-flash-lite"
        ).strip()
        or "limited-default,gemini-flash-lite"
    )
    bootstrap_key_rpm: int = field(
        default_factory=lambda: int(
            os.environ.get("BOOTSTRAP_KEY_RPM", "15") or "15"
        )
    )
    bootstrap_key_budget: int = field(
        default_factory=lambda: int(
            os.environ.get("BOOTSTRAP_KEY_BUDGET", "50000") or "50000"
        )
    )
    bootstrap_key_max_tokens: int = field(
        default_factory=lambda: int(
            os.environ.get("BOOTSTRAP_KEY_MAX_TOKENS", "1024") or "1024"
        )
    )
    bootstrap_key_max_input_chars: int = field(
        default_factory=lambda: int(
            os.environ.get("BOOTSTRAP_KEY_MAX_INPUT_CHARS", "16000") or "16000"
        )
    )
    upstream_timeout_seconds: float = field(
        default_factory=lambda: float(
            os.environ.get("UPSTREAM_TIMEOUT_SECONDS", "60.0")
        )
    )
    upstream_stream_read_timeout_seconds: float = field(
        default_factory=lambda: float(
            os.environ.get("UPSTREAM_STREAM_READ_TIMEOUT_SECONDS", "300.0")
        )
    )
    sse_heartbeat_interval_seconds: float = field(
        default_factory=lambda: float(
            os.environ.get("SSE_HEARTBEAT_INTERVAL_SECONDS", "15.0")
        )
    )
    upstream_max_connections: int = field(
        default_factory=lambda: int(
            os.environ.get("UPSTREAM_MAX_CONNECTIONS", "100")
        )
    )
    upstream_max_keepalive_connections: int = field(
        default_factory=lambda: int(
            os.environ.get("UPSTREAM_MAX_KEEPALIVE_CONNECTIONS", "20")
        )
    )
    enable_admin_routes: bool = field(
        default_factory=lambda: _parse_bool(
            os.environ.get("ENABLE_ADMIN_ROUTES"), default=True
        )
    )
    enable_public_health: bool = field(
        default_factory=lambda: _parse_bool(
            os.environ.get("ENABLE_PUBLIC_HEALTH"), default=True
        )
    )
    hide_health_details: bool = field(
        default_factory=lambda: _parse_bool(
            os.environ.get("HIDE_HEALTH_DETAILS"), default=False
        )
    )
    max_request_body_bytes: int = field(
        default_factory=lambda: int(
            os.environ.get("MAX_REQUEST_BODY_BYTES", "262144")
        )
    )
    admin_auth_failure_rpm_limit: int = field(
        default_factory=lambda: int(
            os.environ.get("ADMIN_AUTH_FAILURE_RPM_LIMIT", "5")
        )
    )
    cors_allow_origins: tuple[str, ...] = field(
        default_factory=lambda: _parse_cors_origins(
            os.environ.get("CORS_ALLOW_ORIGINS")
        )
    )

    def __post_init__(self) -> None:
        self.database_url = _normalize_database_url(self.database_url)
        self.upstream_base_url = _normalize_upstream_base_url(self.upstream_base_url)

    def storage_backend(self) -> str:
        """Return 'postgresql' when a Postgres DATABASE_URL is configured, else 'sqlite'."""
        url = (self.database_url or "").strip().lower()
        if url.startswith("postgresql://") or url.startswith("postgres://"):
            return "postgresql"
        return "sqlite"

    def resolve_upstream_model(self, requested_model: str) -> str:
        """Map a consumer-facing virtual model name to the actual upstream model."""
        return self.model_map.get(requested_model, requested_model)


_settings: Settings | None = None


def get_settings() -> Settings:
    """Return the active Settings instance."""
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def reload_settings(**overrides) -> Settings:
    """Reload settings from environment and apply optional test overrides."""
    global _settings
    s = Settings()
    for key, value in overrides.items():
        if hasattr(s, key):
            if key == "database_url":
                value = _normalize_database_url(value)
            elif key == "upstream_base_url":
                value = _normalize_upstream_base_url(value)
            setattr(s, key, value)
    _settings = s
    return _settings
