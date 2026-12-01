#!/usr/bin/env bash
# ==============================================================================
# Model-Gate Turnkey Hardened Tor v3 (.onion) Bootstrap Script
# Automates Phase 2 (.env + x25519 Client Auth), Phase 3 (Docker Compose +
# volume injection + hostname discovery), and Phase 5 (Out-of-band vk_live_...
# virtual key issuance).
# ==============================================================================
set -euo pipefail

CLIENT_NAME="alice"
ALLOWED_MODELS="limited-default,gemini-flash-lite"
RPM_LIMIT="15"
TOKEN_BUDGET="50000"
MAX_TOKENS="1024"
MAX_INPUT_CHARS="16000"
OUT_DIR="./tor_clients"
SKIP_DOCKER="0"

usage() {
    cat <<EOF
Usage: $0 [options]

Options:
  --client <name>            Client identifier for Tor x25519 & virtual key (default: alice)
  --models <csv>             Comma-separated allowed model aliases (default: limited-default,gemini-flash-lite)
  --rpm <int>                Requests-per-minute quota (default: 15)
  --budget <int>             Total token budget across requests (default: 50000)
  --max-tokens <int>         Max output tokens per request (default: 1024)
  --max-input-chars <int>    Max input message characters per request (default: 16000)
  --out-dir <path>           Output directory for Tor client credentials (default: ./tor_clients)
  --skip-docker              Generate .env and x25519 client keys only (skip Docker stack & CLI key creation)
  -h, --help                 Show this help message
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --client)
            CLIENT_NAME="$2"
            shift 2
            ;;
        --models)
            ALLOWED_MODELS="$2"
            shift 2
            ;;
        --rpm)
            RPM_LIMIT="$2"
            shift 2
            ;;
        --budget)
            TOKEN_BUDGET="$2"
            shift 2
            ;;
        --max-tokens)
            MAX_TOKENS="$2"
            shift 2
            ;;
        --max-input-chars)
            MAX_INPUT_CHARS="$2"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --skip-docker)
            SKIP_DOCKER="1"
            shift 1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

PYTHON_BIN="python3"
if ! "${PYTHON_BIN}" -c "import sys" >/dev/null 2>&1; then
    PYTHON_BIN="python"
fi

generate_hex32() {
    if "${PYTHON_BIN}" -c "import sys" >/dev/null 2>&1; then
        "${PYTHON_BIN}" -c "import secrets; print(secrets.token_hex(32))"
    else
        openssl rand -hex 32
    fi
}

echo "=== [Step 1/5] Initializing Hardened .env Configuration ==="
if [ ! -f ".env" ]; then
    cp .env.onion.example .env
    chmod 0600 .env
    echo "Created .env from .env.onion.example (mode 0600)."
else
    chmod 0600 .env
    echo "Using existing .env (mode 0600)."
fi

PEPPER_SECRET="$(generate_hex32)"
ADMIN_SECRET="$(generate_hex32)"

"${PYTHON_BIN}" - ".env" "${PEPPER_SECRET}" "${ADMIN_SECRET}" "${GEMINI_API_KEY:-}" <<'PYEOF'
import pathlib
import sys

env_path = pathlib.Path(sys.argv[1])
pepper = sys.argv[2]
admin_key = sys.argv[3]
env_gemini = sys.argv[4]

text = env_path.read_text(encoding="utf-8")
if "replace_with_64_hex_char_csprng_secret_pepper" in text:
    text = text.replace("replace_with_64_hex_char_csprng_secret_pepper", pepper)
if "replace_with_64_hex_char_csprng_admin_master_key" in text:
    text = text.replace("replace_with_64_hex_char_csprng_admin_master_key", admin_key)
if env_gemini and "AIzaSy_YOUR_REAL_GEMINI_API_KEY_HERE" in text:
    text = text.replace("AIzaSy_YOUR_REAL_GEMINI_API_KEY_HERE", env_gemini)
env_path.write_text(text, encoding="utf-8")
PYEOF

echo "=== [Step 2/5] Generating Tor v3 x25519 Client Authorization Keypair ==="
mkdir -p "${OUT_DIR}"
chmod 0700 "${OUT_DIR}"

"${PYTHON_BIN}" deploy/tor/generate_onion_client_auth.py \
    --client "${CLIENT_NAME}" \
    --out-dir "${OUT_DIR}"

AUTH_FILE="${OUT_DIR}/${CLIENT_NAME}.auth"
AUTH_PRIV_FILE="${OUT_DIR}/${CLIENT_NAME}.auth_private"
chmod 0600 "${AUTH_FILE}" "${AUTH_PRIV_FILE}" 2>/dev/null || true

if [ "${SKIP_DOCKER}" = "1" ]; then
    echo "=== [--skip-docker] Dry-run complete ==="
    echo "Server Auth File : ${AUTH_FILE}"
    echo "Client Auth File : ${AUTH_PRIV_FILE}"
    exit 0
fi

echo "=== [Step 3/5] Building Images, Injecting x25519 Auth Key & Launching Stack ==="
docker compose -f docker-compose.onion.yml build

# Seed the Tor Hidden Service authorized_clients volume before starting tor-hs
docker compose -f docker-compose.onion.yml run --rm --no-deps --entrypoint sh tor-hs -c \
    "mkdir -p /var/lib/tor/model_gate/authorized_clients && chmod 0700 /var/lib/tor /var/lib/tor/model_gate /var/lib/tor/model_gate/authorized_clients"

docker compose -f docker-compose.onion.yml run --rm --no-deps -T --entrypoint sh tor-hs -c \
    "cat > /var/lib/tor/model_gate/authorized_clients/${CLIENT_NAME}.auth && chmod 0600 /var/lib/tor/model_gate/authorized_clients/${CLIENT_NAME}.auth" < "${AUTH_FILE}"

docker compose -f docker-compose.onion.yml up -d

echo "Waiting for Tor v3 .onion hostname generation (up to 30s)..."
ONION_HOST=""
for _ in $(seq 1 30); do
    if ONION_RAW="$(docker exec model-gate-tor-hs cat /var/lib/tor/model_gate/hostname 2>/dev/null)" && [ -n "${ONION_RAW}" ]; then
        ONION_HOST="$(echo "${ONION_RAW}" | tr -d '\r\n[:space:]')"
        break
    fi
    sleep 1
done

if [ -z "${ONION_HOST}" ]; then
    echo "[ERROR] Timed out waiting for /var/lib/tor/model_gate/hostname inside model-gate-tor-hs." >&2
    exit 1
fi

ONION_ID="${ONION_HOST%.onion}"
"${PYTHON_BIN}" - "${AUTH_PRIV_FILE}" "${ONION_ID}" <<'PYEOF'
import pathlib
import sys

priv_path = pathlib.Path(sys.argv[1])
onion_id = sys.argv[2].strip()
content = priv_path.read_text(encoding="utf-8")
content = content.replace("<56-char-v3-onion-id>", onion_id)
priv_path.write_text(content, encoding="utf-8")
PYEOF

echo "=== [Step 4/5] Issuing Scoped Virtual Consumer Key (vk_live_...) Out-of-Band ==="
KEY_JSON="$(docker exec model-gate-app python cli.py --json create-key \
    --name "${CLIENT_NAME}" \
    --models "${ALLOWED_MODELS}" \
    --rpm "${RPM_LIMIT}" \
    --budget "${TOKEN_BUDGET}" \
    --max-tokens "${MAX_TOKENS}" \
    --max-input-chars "${MAX_INPUT_CHARS}")"

VIRTUAL_KEY="$("${PYTHON_BIN}" -c 'import json,sys; print(json.loads(sys.stdin.read())["api_key"])' <<<"${KEY_JSON}")"
KEY_ID="$("${PYTHON_BIN}" -c 'import json,sys; print(json.loads(sys.stdin.read())["key_id"])' <<<"${KEY_JSON}")"

echo ""
echo "=============================================================================="
echo "=== [Step 5/5] Model-Gate Hardened Tor v3 (.onion) Ready ==="
echo "=============================================================================="
echo "Onion Base URL       : http://${ONION_HOST}/v1"
echo "Client Name          : ${CLIENT_NAME}"
echo "Client Tor Auth File : ${AUTH_PRIV_FILE}"
echo "Virtual Key ID       : ${KEY_ID}"
echo "Virtual Consumer Key : ${VIRTUAL_KEY}"
echo ""
echo "Consumer Smoke-Test Command (requires local Tor SOCKS5h with ClientOnionAuthDir):"
echo "  curl --socks5-hostname 127.0.0.1:9050 \\"
echo "    -H \"Authorization: Bearer ${VIRTUAL_KEY}\" \\"
echo "    \"http://${ONION_HOST}/v1/models\""
echo "=============================================================================="
