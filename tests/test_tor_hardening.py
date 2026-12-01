"""Dark-web and Tor v3 (.onion) adversarial security hardening test suite."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import reload_settings
from app.main import app
from deploy.tor.generate_onion_client_auth import (
    build_tor_auth_records,
    generate_x25519_keypair_b32,
    main as gen_auth_main,
)
from tests.conftest import DUMMY_ADMIN_KEY, DUMMY_GEMINI_KEY, DUMMY_PEPPER


def test_request_body_size_limit_rejects_large_content_length_and_streamed_chunks(
    client: TestClient, consumer_key
):
    """Requests exceeding MAX_REQUEST_BODY_BYTES (via Content-Length or chunked stream) return 413 before Pydantic parsing."""
    reload_settings(
        gemini_api_key=DUMMY_GEMINI_KEY,
        admin_master_key=DUMMY_ADMIN_KEY,
        key_hash_pepper=DUMMY_PEPPER,
        max_request_body_bytes=2048,
    )

    oversized_body = json.dumps(
        {
            "model": "limited-default",
            "messages": [{"role": "user", "content": "A" * 4096}],
        }
    ).encode("utf-8")

    # 1. Standard request with Content-Length > 2048
    resp = client.post(
        "/v1/chat/completions",
        headers={
            "Authorization": f"Bearer {consumer_key['api_key']}",
            "Content-Type": "application/json",
        },
        content=oversized_body,
    )
    assert resp.status_code == 413
    err = resp.json()["error"]
    assert err["type"] == "invalid_request_error"
    assert err["code"] == "payload_too_large"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("x-content-type-options") == "nosniff"

    # 2. Direct ASGI streaming test without Content-Length header (simulating chunked transfer bomb)
    chunks = [b'{"model":"limited-default","messages":[{"role":"user","content":"', b"B" * 1500, b"C" * 1500, b'"}]}']
    sent_messages = []
    receive_calls = 0

    async def mock_receive():
        nonlocal receive_calls
        idx = receive_calls
        receive_calls += 1
        if idx < len(chunks):
            return {
                "type": "http.request",
                "body": chunks[idx],
                "more_body": idx < len(chunks) - 1,
            }
        return {"type": "http.request", "body": b"", "more_body": False}

    async def mock_send(message):
        sent_messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/v1/chat/completions",
        "raw_path": b"/v1/chat/completions",
        "query_string": b"",
        "headers": [
            (
                b"authorization",
                f"Bearer {consumer_key['api_key']}".encode("ascii"),
            ),
            (b"content-type", b"application/json"),
            (b"transfer-encoding", b"chunked"),
        ],
    }

    asyncio.run(app(scope, mock_receive, mock_send))
    start_msg = [m for m in sent_messages if m["type"] == "http.response.start"][0]
    body_msg = [m for m in sent_messages if m["type"] == "http.response.body"][0]
    assert start_msg["status"] == 413
    parsed = json.loads(body_msg["body"].decode("utf-8"))
    assert parsed["error"]["code"] == "payload_too_large"
    # Stream was aborted as soon as cumulative bytes exceeded 2048 (after 3rd chunk, before 4th chunk)
    assert receive_calls == 3


def test_pre_auth_middleware_rejects_unauthenticated_payload_bomb_before_reading_body():
    """Unauthenticated POST /v1/chat/completions is rejected with 401 before receive() is ever called."""
    receive_called = False

    async def forbidden_receive():
        nonlocal receive_called
        receive_called = True
        return {"type": "http.request", "body": b"X" * 1000000, "more_body": False}

    sent_messages = []

    async def mock_send(message):
        sent_messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/v1/chat/completions",
        "raw_path": b"/v1/chat/completions",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json")],
    }

    asyncio.run(app(scope, forbidden_receive, mock_send))
    assert receive_called is False
    start_msg = [m for m in sent_messages if m["type"] == "http.response.start"][0]
    assert start_msg["status"] == 401


def test_enable_admin_routes_false_unmounts_entire_admin_plane(client: TestClient):
    """When ENABLE_ADMIN_ROUTES=false, /admin and /admin/api/* return uniform 404 even with valid ADMIN_MASTER_KEY."""
    reload_settings(
        gemini_api_key=DUMMY_GEMINI_KEY,
        admin_master_key=DUMMY_ADMIN_KEY,
        key_hash_pepper=DUMMY_PEPPER,
        enable_admin_routes=False,
    )

    for path in ("/admin", "/admin/", "/admin/api/keys", "/admin/api/config", "/admin/api/usage"):
        resp = client.get(path, headers={"X-Admin-Key": DUMMY_ADMIN_KEY})
        assert resp.status_code == 404
        assert resp.json()["error"]["code"] == "http_404"

    session_resp = client.post(
        "/admin/api/session", json={"admin_key": DUMMY_ADMIN_KEY}
    )
    assert session_resp.status_code == 404
    assert session_resp.json()["error"]["code"] == "http_404"


def test_hide_health_details_and_disable_public_health(client: TestClient):
    """HIDE_HEALTH_DETAILS=true returns only {'status': 'ok'} and ENABLE_PUBLIC_HEALTH=false returns 404."""
    reload_settings(
        gemini_api_key=DUMMY_GEMINI_KEY,
        admin_master_key=DUMMY_ADMIN_KEY,
        key_hash_pepper=DUMMY_PEPPER,
        hide_health_details=True,
        enable_public_health=True,
    )

    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
    assert "version" not in resp.json()
    assert "storage_backend" not in resp.json()
    assert "service" not in resp.json()

    reload_settings(
        gemini_api_key=DUMMY_GEMINI_KEY,
        admin_master_key=DUMMY_ADMIN_KEY,
        key_hash_pepper=DUMMY_PEPPER,
        enable_public_health=False,
    )
    resp_disabled = client.get("/health")
    assert resp_disabled.status_code == 404
    assert resp_disabled.json()["error"]["code"] == "http_404"


def test_admin_auth_brute_force_rate_limit_lockout(client: TestClient):
    """Failed admin authentication attempts trigger 429 lockout after ADMIN_AUTH_FAILURE_RPM_LIMIT failures."""
    reload_settings(
        gemini_api_key=DUMMY_GEMINI_KEY,
        admin_master_key=DUMMY_ADMIN_KEY,
        key_hash_pepper=DUMMY_PEPPER,
        admin_auth_failure_rpm_limit=3,
    )

    # First 3 wrong attempts record failures and return 401
    for i in range(3):
        r = client.post(
            "/admin/api/session", json={"admin_key": f"wrong-key-{i}"}
        )
        assert r.status_code == 401

    # 4th attempt is locked out with 429 Too Many Requests
    r_locked = client.post(
        "/admin/api/session", json={"admin_key": "wrong-key-4"}
    )
    assert r_locked.status_code == 429
    assert r_locked.json()["error"]["code"] == "http_429"

    # Direct /admin/api/keys endpoint is also locked out with 429 during the window
    r_api_locked = client.get(
        "/admin/api/keys", headers={"X-Admin-Key": "wrong-key-5"}
    )
    assert r_api_locked.status_code == 429


def test_zero_fingerprint_validation_and_404_errors_and_security_headers(
    client: TestClient, consumer_key
):
    """Malformed payloads and unknown routes never echo attacker input or Pydantic internals and emit strict headers."""
    canary_payload = "ATTACKER_ECHO_CANARY_99887766"
    resp_invalid = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {consumer_key['api_key']}"},
        json={"model": "limited-default", "messages": canary_payload},
    )
    assert resp_invalid.status_code == 400
    assert canary_payload not in resp_invalid.text
    assert "pydantic" not in resp_invalid.text.lower()
    assert resp_invalid.json()["error"]["code"] == "validation_error"

    # Unknown route returns uniform OpenAI 404 JSON without echoing path canary
    resp_404 = client.get(f"/unknown-probe-{canary_payload}")
    assert resp_404.status_code == 404
    assert canary_payload not in resp_404.text
    assert resp_404.json()["error"]["code"] == "http_404"

    # Security headers present on /admin and API responses
    admin_html = client.get("/admin")
    assert admin_html.status_code == 200
    assert "default-src 'none'" in admin_html.headers.get("content-security-policy", "")
    assert "frame-ancestors 'none'" in admin_html.headers.get("content-security-policy", "")
    assert admin_html.headers.get("x-frame-options") == "DENY"
    assert admin_html.headers.get("x-content-type-options") == "nosniff"
    assert admin_html.headers.get("referrer-policy") == "no-referrer"
    assert admin_html.headers.get("cross-origin-resource-policy") == "same-origin"


def test_generate_onion_client_auth_produces_valid_52_char_base32_x25519_keys(
    tmp_path: Path, capsys
):
    """Verify Tor v3 x25519 client authorization generator produces RFC 7748 52-char base32 keys."""
    pub_b32, priv_b32 = generate_x25519_keypair_b32()
    assert len(pub_b32) == 52
    assert len(priv_b32) == 52
    assert len(base64.b32decode(pub_b32 + "====")) == 32
    assert len(base64.b32decode(priv_b32 + "====")) == 32

    onion_addr = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"
    rec = build_tor_auth_records("alice_client", onion_hostname=onion_addr)
    assert rec["server_auth_line"].startswith("descriptor:x25519:")
    assert rec["client_auth_line"].startswith(
        "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx:descriptor:x25519:"
    )

    rc = gen_auth_main(
        [
            "--client",
            "alice",
            "--onion",
            onion_addr,
            "--out-dir",
            str(tmp_path),
            "--json",
        ]
    )
    assert rc == 0
    cli_json = json.loads(capsys.readouterr().out)
    assert (tmp_path / "alice.auth").exists()
    assert (tmp_path / "alice.auth_private").exists()
    assert (tmp_path / "alice.auth").read_text(encoding="utf-8").strip() == cli_json[
        "server_auth_line"
    ]


def test_bootstrap_onion_script_contract_and_lf_line_endings():
    """Verify deploy/tor/bootstrap-onion.sh exists, uses LF line endings, and defines all required flags and workflow steps."""
    repo_root = Path(__file__).resolve().parent.parent
    script_path = repo_root / "deploy" / "tor" / "bootstrap-onion.sh"
    assert script_path.exists(), "deploy/tor/bootstrap-onion.sh must exist"

    raw_bytes = script_path.read_bytes()
    assert b"\r\n" not in raw_bytes, "deploy/tor/bootstrap-onion.sh must use LF line endings only"

    content = raw_bytes.decode("utf-8")
    assert content.startswith("#!/usr/bin/env bash\n")
    assert "set -euo pipefail" in content

    required_tokens = [
        "--client",
        "--models",
        "--rpm",
        "--budget",
        "--max-tokens",
        "--max-input-chars",
        "--out-dir",
        "--skip-docker",
        ".env.onion.example",
        "generate_onion_client_auth.py",
        "docker-compose.onion.yml",
        "/var/lib/tor/model_gate/authorized_clients",
        "/var/lib/tor/model_gate/hostname",
        "cli.py",
        "create-key",
        "--socks5-hostname 127.0.0.1:9050",
    ]
    for token in required_tokens:
        assert token in content, f"Expected token '{token}' in deploy/tor/bootstrap-onion.sh"


def test_bootstrap_onion_skip_docker_execution(tmp_path: Path):
    """Execute deploy/tor/bootstrap-onion.sh --skip-docker in an isolated temp workspace and verify .env + x25519 keys."""
    bash_bin = shutil.which("bash")
    if not bash_bin:
        return

    repo_root = Path(__file__).resolve().parent.parent
    (tmp_path / "deploy" / "tor").mkdir(parents=True)
    shutil.copy2(repo_root / ".env.onion.example", tmp_path / ".env.onion.example")
    shutil.copy2(
        repo_root / "deploy" / "tor" / "bootstrap-onion.sh",
        tmp_path / "deploy" / "tor" / "bootstrap-onion.sh",
    )
    shutil.copy2(
        repo_root / "deploy" / "tor" / "generate_onion_client_auth.py",
        tmp_path / "deploy" / "tor" / "generate_onion_client_auth.py",
    )

    env = os.environ.copy()
    env["GEMINI_API_KEY"] = "AIzaSyTestBootstrapInjectionKey12345"

    proc = subprocess.run(
        [
            bash_bin,
            "deploy/tor/bootstrap-onion.sh",
            "--client",
            "bob_client",
            "--out-dir",
            "./custom_tor_clients",
            "--skip-docker",
        ],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"bootstrap-onion.sh failed: {proc.stderr}\n{proc.stdout}"

    env_text = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "replace_with_64_hex_char_csprng_secret_pepper" not in env_text
    assert "replace_with_64_hex_char_csprng_admin_master_key" not in env_text
    assert "GEMINI_API_KEY=AIzaSyTestBootstrapInjectionKey12345" in env_text

    auth_file = tmp_path / "custom_tor_clients" / "bob_client.auth"
    priv_file = tmp_path / "custom_tor_clients" / "bob_client.auth_private"
    assert auth_file.exists()
    assert priv_file.exists()
    assert auth_file.read_text(encoding="utf-8").strip().startswith("descriptor:x25519:")
    assert ":descriptor:x25519:" in priv_file.read_text(encoding="utf-8").strip()


