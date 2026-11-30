#!/bin/sh
set -eu

HS_DIR="/var/lib/tor/model_gate"
AUTH_DIR="${HS_DIR}/authorized_clients"
REQUIRE_AUTH="${REQUIRE_TOR_CLIENT_AUTH:-1}"

mkdir -p "${AUTH_DIR}"
chmod 0700 /var/lib/tor "${HS_DIR}" "${AUTH_DIR}"

if [ "${REQUIRE_AUTH}" = "1" ]; then
    auth_count=$(find "${AUTH_DIR}" -maxdepth 1 -type f -name "*.auth" | wc -l)
    if [ "${auth_count}" -eq 0 ]; then
        echo "[FATAL] REQUIRE_TOR_CLIENT_AUTH=1 but no *.auth files exist in ${AUTH_DIR}." >&2
        echo "[FATAL] Generate an x25519 client keypair first using deploy/tor/generate_onion_client_auth.py." >&2
        exit 1
    fi
    chmod 0600 "${AUTH_DIR}"/*.auth
fi

exec tor -f /etc/tor/torrc
