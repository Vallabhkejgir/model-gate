"""Dark-web and Tor v3 (.onion) adversarial security hardening test suite."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import _normalize_upstream_base_url, reload_settings
from app.database import init_db
from app.main import app
from app.security import parse_virtual_key_id
from app.upstream import map_upstream_error
from deploy.tor.cloud_decoy_port import (
    CloudDecoyHandler,
    build_decoy_response,
    ping_keepalive_once,
    resolve_keepalive_interval,
    resolve_keepalive_url,
)
from deploy.tor.generate_onion_client_auth import (
    build_tor_auth_records,
    generate_x25519_keypair_b32,
    main as gen_auth_main,
)
from deploy.tor.generate_render_onion_secrets import (
    _ed_encode_point,
    _ed_scalarmult_base,
    compute_tor_v3_onion_hostname,
    generate_render_onion_bundle,
    generate_tor_v3_hs_identity,
    main as gen_render_main,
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


def test_generate_render_onion_secrets_tor_v3_ed25519_and_checksum_spec(
    tmp_path: Path, capsys
):
    """Verify Tor v3 Ed25519 96B/64B binary headers, SHA3-256 56-char .onion checksum, pure-Python fallback, and bundle output."""
    deterministic_seed = bytes(range(32))
    hs = generate_tor_v3_hs_identity(seed=deterministic_seed)

    secret_bytes = base64.b64decode(str(hs["hs_secret_b64"]))
    public_bytes = base64.b64decode(str(hs["hs_public_b64"]))
    assert len(secret_bytes) == 96
    assert len(public_bytes) == 64
    assert secret_bytes[:32] == b"== ed25519v1-secret: type0 ==\x00\x00\x00"
    assert public_bytes[:32] == b"== ed25519v1-public: type0 ==\x00\x00\x00"

    # Verify clamped scalar in secret_bytes matches pure-Python Ed25519 public key derivation
    clamped_scalar = int.from_bytes(secret_bytes[32:64], "little")
    pure_pub_32 = _ed_encode_point(_ed_scalarmult_base(clamped_scalar))
    assert public_bytes[32:] == pure_pub_32

    # Verify 56-char .onion hostname obeys Tor rend-spec-v3 SHA3-256 checksum
    onion_hostname = str(hs["onion_hostname"])
    assert onion_hostname.endswith(".onion")
    onion_id = onion_hostname[: -len(".onion")]
    assert len(onion_id) == 56
    decoded_raw = base64.b32decode(onion_id.upper())
    assert len(decoded_raw) == 35
    assert decoded_raw[:32] == public_bytes[32:]
    assert decoded_raw[34:35] == b"\x03"
    expected_checksum = hashlib.sha3_256(
        b".onion checksum" + public_bytes[32:] + b"\x03"
    ).digest()[:2]
    assert decoded_raw[32:34] == expected_checksum
    assert compute_tor_v3_onion_hostname(public_bytes[32:]) == onion_hostname

    # Verify CLI JSON bundle and file output
    rc = gen_render_main(
        [
            "--client",
            "render_alice",
            "--models",
            "limited-default,gemini-flash-lite",
            "--rpm",
            "20",
            "--budget",
            "75000",
            "--out-dir",
            str(tmp_path),
            "--json",
        ]
    )
    assert rc == 0
    bundle = json.loads(capsys.readouterr().out)
    assert bundle["TOR_HS_HOSTNAME"].endswith(".onion")
    assert len(bundle["TOR_HS_HOSTNAME"]) == 62
    assert bundle["TOR_CLIENT_AUTH_LINE"].startswith("descriptor:x25519:")
    assert bundle["client_auth_private_line"].startswith(
        f"{bundle['onion_id']}:descriptor:x25519:"
    )
    assert parse_virtual_key_id(bundle["BOOTSTRAP_VIRTUAL_KEY"]) is not None
    assert (tmp_path / "render_alice.auth_private").exists()
    assert (tmp_path / "render_alice.auth").exists()


def test_bootstrap_virtual_key_seeds_on_init_db_without_ssh_shell(
    client: TestClient, tmp_path: Path
):
    """BOOTSTRAP_VIRTUAL_KEY idempotently seeds a usable virtual consumer key during init_db() and authenticates /v1/models."""
    bundle = generate_render_onion_bundle(
        client_name="render_free_user",
        allowed_models="limited-default,gemini-flash-lite",
        rpm_limit=12,
        token_budget=25000,
    )
    bootstrap_vk = str(bundle["BOOTSTRAP_VIRTUAL_KEY"])
    db_file = str(tmp_path / "render_bootstrap.db")

    reload_settings(
        gemini_api_key=DUMMY_GEMINI_KEY,
        admin_master_key=DUMMY_ADMIN_KEY,
        key_hash_pepper=DUMMY_PEPPER,
        database_url="",
        database_path=db_file,
        bootstrap_virtual_key=bootstrap_vk,
        bootstrap_key_name="render_free_user",
        bootstrap_key_models="limited-default,gemini-flash-lite",
        bootstrap_key_rpm=12,
        bootstrap_key_budget=25000,
    )
    # Call init_db twice to verify idempotency (ON CONFLICT DO NOTHING)
    init_db(db_file)
    init_db(db_file)

    resp = client.get(
        "/v1/models",
        headers={"Authorization": f"Bearer {bootstrap_vk}"},
    )
    assert resp.status_code == 200
    model_ids = [m["id"] for m in resp.json()["data"]]
    assert model_ids == ["limited-default", "gemini-flash-lite"]


def test_cloud_decoy_port_isolation_and_render_cloud_bundle_files():
    """Verify cloud_decoy_port.py has zero app imports, serves 200 only on / and /health, and cloud Docker files use LF."""
    status_root, body_root = build_decoy_response("GET", "/")
    assert status_root == 200
    assert json.loads(body_root.decode("utf-8")) == {"status": "ok"}

    status_health, body_health = build_decoy_response("GET", "/health?probe=1")
    assert status_health == 200
    assert json.loads(body_health.decode("utf-8")) == {"status": "ok"}

    status_head, _ = build_decoy_response("HEAD", "/health")
    assert status_head == 200

    for forbidden_path in ("/v1/models", "/v1/chat/completions", "/admin", "/admin/api/keys"):
        st, body = build_decoy_response("GET", forbidden_path)
        assert st == 404
        assert json.loads(body.decode("utf-8"))["error"]["code"] == "http_404"

    st_post, _ = build_decoy_response("POST", "/health")
    assert st_post == 404

    repo_root = Path(__file__).resolve().parent.parent
    decoy_src = (repo_root / "deploy" / "tor" / "cloud_decoy_port.py").read_text(
        encoding="utf-8"
    )
    assert "from app" not in decoy_src
    assert "import app" not in decoy_src

    for rel_path in (
        "deploy/tor/cloud_entrypoint.sh",
        "Dockerfile.onion-cloud",
        "render.yaml",
    ):
        fpath = repo_root / rel_path
        assert fpath.exists(), f"{rel_path} must exist"
        raw = fpath.read_bytes()
        assert b"\r\n" not in raw, f"{rel_path} must use LF line endings"

    entrypoint_text = (repo_root / "deploy" / "tor" / "cloud_entrypoint.sh").read_text(
        encoding="utf-8"
    )
    assert "TOR_HS_ED25519_SECRET_B64" in entrypoint_text
    assert "TOR_CLIENT_AUTH_LINE" in entrypoint_text
    assert "cloud_decoy_port.py" in entrypoint_text
    assert "--uds" in entrypoint_text

    render_yaml_text = (repo_root / "render.yaml").read_text(encoding="utf-8")
    assert "Dockerfile.onion-cloud" in render_yaml_text
    assert "BOOTSTRAP_VIRTUAL_KEY" in render_yaml_text
    assert 'ENABLE_ADMIN_ROUTES' in render_yaml_text


def test_generate_render_onion_secrets_runs_from_external_working_directory(
    tmp_path: Path,
):
    """Running generate_render_onion_secrets.py via absolute path from an external CWD succeeds without ModuleNotFoundError."""
    repo_root = Path(__file__).resolve().parent.parent
    script_abs = repo_root / "deploy" / "tor" / "generate_render_onion_secrets.py"

    proc = subprocess.run(
        [
            sys.executable,
            str(script_abs),
            "--client",
            "ext_cwd_user",
            "--out-dir",
            str(tmp_path / "ext_out"),
            "--json",
        ],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"External CWD execution failed: {proc.stderr}"
    payload = json.loads(proc.stdout)
    assert payload["client_name"] == "ext_cwd_user"
    assert payload["TOR_HS_HOSTNAME"].endswith(".onion")
    assert (tmp_path / "ext_out" / "ext_cwd_user.auth_private").exists()


def test_cloud_decoy_self_keepalive_url_resolution_and_ping():
    """Verify resolve_keepalive_url(), resolve_keepalive_interval(), and ping_keepalive_once() against a live decoy HTTPServer."""
    from http.server import HTTPServer
    import threading

    # 1. URL resolution priority: KEEPALIVE_URL > RENDER_EXTERNAL_URL/health > disabled
    assert (
        resolve_keepalive_url({"RENDER_EXTERNAL_URL": "https://model-gate-onion.onrender.com/"})
        == "https://model-gate-onion.onrender.com/health"
    )
    assert (
        resolve_keepalive_url(
            {
                "KEEPALIVE_URL": "https://custom-ping.example.com/health",
                "RENDER_EXTERNAL_URL": "https://model-gate-onion.onrender.com",
            }
        )
        == "https://custom-ping.example.com/health"
    )
    assert (
        resolve_keepalive_url(
            {
                "KEEPALIVE_ENABLED": "false",
                "RENDER_EXTERNAL_URL": "https://model-gate-onion.onrender.com",
            }
        )
        == ""
    )
    assert resolve_keepalive_url({}) == ""

    # 2. Interval resolution and clamping
    assert resolve_keepalive_interval({}) == 600.0
    assert resolve_keepalive_interval({"KEEPALIVE_INTERVAL_SECONDS": "10"}, min_seconds=30.0) == 30.0
    assert resolve_keepalive_interval({"KEEPALIVE_INTERVAL_SECONDS": "420"}, min_seconds=30.0) == 420.0

    # 3. Live loopback ping against CloudDecoyHandler
    server = HTTPServer(("127.0.0.1", 0), CloudDecoyHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status = ping_keepalive_once(f"http://127.0.0.1:{port}/health", timeout=5.0)
        assert status == 200
        # Unreachable endpoint returns 0 without raising
        assert ping_keepalive_once("http://127.0.0.1:1/health", timeout=0.5) == 0
    finally:
        server.shutdown()
        server.server_close()


def test_normalize_upstream_base_url_and_map_upstream_error_404_503(capsys):
    """Verify _normalize_upstream_base_url fixes common Render URL typos and map_upstream_error handles 404/503 with zero-leak stderr logging."""
    expected_base = "https://generativelanguage.googleapis.com/v1beta/openai"
    assert (
        _normalize_upstream_base_url(
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
        )
        == expected_base
    )
    assert (
        _normalize_upstream_base_url(
            "https://generativelanguage.googleapis.com/v1beta/"
        )
        == expected_base
    )
    assert (
        _normalize_upstream_base_url("https://generativelanguage.googleapis.com")
        == expected_base
    )
    assert (
        _normalize_upstream_base_url("https://generativelanguage.googleapis.com/v1")
        == "https://generativelanguage.googleapis.com/v1/openai"
    )

    cfg = reload_settings(
        gemini_api_key=DUMMY_GEMINI_KEY,
        admin_master_key=DUMMY_ADMIN_KEY,
        key_hash_pepper=DUMMY_PEPPER,
        upstream_base_url="https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
    )
    assert cfg.upstream_base_url == expected_base

    # 1. Upstream 404 with JSON message containing secret is scrubbed and mapped to upstream_not_found
    st_404, err_404 = map_upstream_error(
        404,
        json.dumps(
            {
                "error": {
                    "message": f"models/gemini-unknown is not found for key {DUMMY_GEMINI_KEY}"
                }
            }
        ),
        settings=cfg,
    )
    assert st_404 == 502
    assert err_404["error"]["code"] == "upstream_not_found"
    assert DUMMY_GEMINI_KEY not in err_404["error"]["message"]
    assert "models/gemini-unknown is not found" in err_404["error"]["message"]

    # 2. Upstream 404 with HTML/non-JSON body falls back to helpful default message
    st_404_html, err_404_html = map_upstream_error(
        404, "<html>404 Not Found</html>", settings=cfg
    )
    assert st_404_html == 502
    assert err_404_html["error"]["code"] == "upstream_not_found"
    assert "Verify UPSTREAM_BASE_URL and MODEL_MAP" in err_404_html["error"]["message"]

    # 3. Upstream 503 maps to 503 upstream_overloaded
    st_503, err_503 = map_upstream_error(
        503,
        json.dumps({"error": {"message": f"The model is overloaded ({DUMMY_GEMINI_KEY})"}}),
        settings=cfg,
    )
    assert st_503 == 503
    assert err_503["error"]["code"] == "upstream_overloaded"
    assert DUMMY_GEMINI_KEY not in err_503["error"]["message"]

    # 4. Verify stderr diagnostic logs were emitted and scrubbed of DUMMY_GEMINI_KEY
    stderr_out = capsys.readouterr().err
    assert "[model-gate upstream] HTTP 404:" in stderr_out
    assert "[model-gate upstream] HTTP 503:" in stderr_out
    assert DUMMY_GEMINI_KEY not in stderr_out






