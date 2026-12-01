"""Generate a complete zero-cost Render Free Docker Tor v3 (.onion) credential bundle.

Produces:
  1. Permanent Tor v3 Hidden Service Ed25519 master keypair:
     - hs_ed25519_secret_key (96 bytes: 32-byte header + 64-byte clamped expanded SHA-512 secret)
     - hs_ed25519_public_key (64 bytes: 32-byte header + 32-byte Ed25519 public key)
     - Deterministic 56-character v3 .onion hostname (RFC / Tor rend-spec-v3 SHA3-256 checksum)
  2. Mandatory Tor v3 x25519 Client Authorization keypair:
     - TOR_CLIENT_AUTH_LINE ("descriptor:x25519:<pub_b32>")
     - <client>.auth_private ("<56-char-onion-id>:descriptor:x25519:<priv_b32>")
  3. Fresh 64-hex CSPRNG KEY_HASH_PEPPER and ADMIN_MASTER_KEY.
  4. Pre-minted BOOTSTRAP_VIRTUAL_KEY (vk_live_<8-hex>_<32-char-secret>) seeded on startup
     without requiring paid Render SSH shell access.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import sys
from pathlib import Path
from typing import Dict, Optional, Tuple

_SCRIPT_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPT_DIR.parents[1]
for _candidate in (str(_REPO_ROOT), str(_SCRIPT_DIR)):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

try:
    from deploy.tor.generate_onion_client_auth import build_tor_auth_records
except ImportError:
    from generate_onion_client_auth import build_tor_auth_records  # type: ignore[no-redef]

_TOR_ED25519_SECRET_HEADER = b"== ed25519v1-secret: type0 ==\x00\x00\x00"
_TOR_ED25519_PUBLIC_HEADER = b"== ed25519v1-public: type0 ==\x00\x00\x00"
_ONION_CHECKSUM_PREFIX = b".onion checksum"
_ONION_V3_VERSION = b"\x03"

# Pure-Python Ed25519 (RFC 8032) curve parameters
_ED_Q = (1 << 255) - 19
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED_BASE_EXT = (_ED_BX % _ED_Q, _ED_BY % _ED_Q, 1, (_ED_BX * _ED_BY) % _ED_Q)


def _ed_add(
    p: Tuple[int, int, int, int], q: Tuple[int, int, int, int]
) -> Tuple[int, int, int, int]:
    """Extended twisted Edwards point addition on Ed25519."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED_Q
    b = ((y1 + x1) * (y2 + x2)) % _ED_Q
    c = (2 * t1 * t2 * _ED_D) % _ED_Q
    d = (2 * z1 * z2) % _ED_Q
    e = (b - a) % _ED_Q
    f = (d - c) % _ED_Q
    g = (d + c) % _ED_Q
    h = (b + a) % _ED_Q
    return ((e * f) % _ED_Q, (g * h) % _ED_Q, (f * g) % _ED_Q, (e * h) % _ED_Q)


def _ed_scalarmult_base(scalar: int) -> Tuple[int, int, int, int]:
    """Multiply the Ed25519 base point by an integer scalar."""
    res = (0, 1, 1, 0)
    addend = _ED_BASE_EXT
    k = scalar
    while k > 0:
        if k & 1:
            res = _ed_add(res, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return res


def _ed_encode_point(pt: Tuple[int, int, int, int]) -> bytes:
    """Encode an extended Ed25519 point to 32-byte little-endian RFC 8032 format."""
    x, y, z, _ = pt
    inv_z = pow(z, _ED_Q - 2, _ED_Q)
    x_aff = (x * inv_z) % _ED_Q
    y_aff = (y * inv_z) % _ED_Q
    encoded = bytearray(y_aff.to_bytes(32, "little"))
    if x_aff & 1:
        encoded[31] |= 0x80
    return bytes(encoded)


def _derive_ed25519_pubkey_from_seed(seed_32: bytes) -> Tuple[bytes, bytes]:
    """Return (clamped_expanded_secret_64_bytes, public_key_32_bytes) from a 32-byte seed."""
    if len(seed_32) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes.")

    digest = bytearray(hashlib.sha512(seed_32).digest())
    digest[0] &= 248
    digest[31] &= 63
    digest[31] |= 64
    expanded_64 = bytes(digest)

    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            PublicFormat,
        )

        priv = Ed25519PrivateKey.from_private_bytes(seed_32)
        pub_32 = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    except Exception:
        scalar = int.from_bytes(expanded_64[:32], "little")
        pub_32 = _ed_encode_point(_ed_scalarmult_base(scalar))

    return expanded_64, pub_32


def compute_tor_v3_onion_hostname(pubkey_32: bytes) -> str:
    """Compute the 56-character v3 .onion hostname from a 32-byte Ed25519 public key.

    Tor rend-spec-v3 section 2.1.2:
      CHECKSUM = H(".onion checksum" | PUBKEY | VERSION)[:2]
      onion_address = base32(PUBKEY | CHECKSUM | VERSION) + ".onion"
    """
    if len(pubkey_32) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes.")
    checksum = hashlib.sha3_256(
        _ONION_CHECKSUM_PREFIX + pubkey_32 + _ONION_V3_VERSION
    ).digest()[:2]
    raw_addr = pubkey_32 + checksum + _ONION_V3_VERSION
    b32_id = base64.b32encode(raw_addr).decode("ascii").lower()
    return f"{b32_id}.onion"


def generate_tor_v3_hs_identity(
    seed: Optional[bytes] = None,
) -> Dict[str, bytes | str]:
    """Generate Tor v3 hs_ed25519_secret_key (96B), hs_ed25519_public_key (64B), and 56-char .onion hostname."""
    raw_seed = seed if seed is not None else secrets.token_bytes(32)
    expanded_64, pub_32 = _derive_ed25519_pubkey_from_seed(raw_seed)

    hs_secret_bytes = _TOR_ED25519_SECRET_HEADER + expanded_64
    hs_public_bytes = _TOR_ED25519_PUBLIC_HEADER + pub_32
    onion_hostname = compute_tor_v3_onion_hostname(pub_32)

    return {
        "pubkey_32": pub_32,
        "hs_secret_bytes": hs_secret_bytes,
        "hs_public_bytes": hs_public_bytes,
        "hs_secret_b64": base64.b64encode(hs_secret_bytes).decode("ascii"),
        "hs_public_b64": base64.b64encode(hs_public_bytes).decode("ascii"),
        "onion_hostname": onion_hostname,
        "onion_id": onion_hostname[: -len(".onion")],
    }


def generate_render_onion_bundle(
    client_name: str = "alice",
    allowed_models: str = "limited-default,gemini-flash-lite",
    rpm_limit: int = 15,
    token_budget: int = 50000,
    max_tokens: int = 1024,
    max_input_chars: int = 16000,
    hs_seed: Optional[bytes] = None,
    client_auth_seed: Optional[bytes] = None,
) -> Dict[str, str | int]:
    """Generate a complete Render Free Docker Tor v3 .onion deployment secret bundle."""
    hs = generate_tor_v3_hs_identity(seed=hs_seed)
    onion_hostname = str(hs["onion_hostname"])
    auth = build_tor_auth_records(
        client_name=client_name,
        onion_hostname=onion_hostname,
        seed=client_auth_seed,
    )

    key_hash_pepper = secrets.token_hex(32)
    admin_master_key = secrets.token_hex(32)
    vk_id = secrets.token_hex(4)
    vk_secret = secrets.token_urlsafe(24)[:32]
    bootstrap_virtual_key = f"vk_live_{vk_id}_{vk_secret}"

    return {
        "client_name": auth["client_name"],
        "onion_hostname": onion_hostname,
        "onion_id": str(hs["onion_id"]),
        "TOR_HS_ED25519_SECRET_B64": str(hs["hs_secret_b64"]),
        "TOR_HS_ED25519_PUBLIC_B64": str(hs["hs_public_b64"]),
        "TOR_HS_HOSTNAME": onion_hostname,
        "TOR_CLIENT_AUTH_LINE": auth["server_auth_line"],
        "client_auth_filename": auth["client_auth_filename"],
        "client_auth_private_line": auth["client_auth_line"],
        "KEY_HASH_PEPPER": key_hash_pepper,
        "ADMIN_MASTER_KEY": admin_master_key,
        "BOOTSTRAP_VIRTUAL_KEY": bootstrap_virtual_key,
        "BOOTSTRAP_KEY_NAME": auth["client_name"],
        "BOOTSTRAP_KEY_MODELS": allowed_models,
        "BOOTSTRAP_KEY_RPM": int(rpm_limit),
        "BOOTSTRAP_KEY_BUDGET": int(token_budget),
        "BOOTSTRAP_KEY_MAX_TOKENS": int(max_tokens),
        "BOOTSTRAP_KEY_MAX_INPUT_CHARS": int(max_input_chars),
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate zero-cost Render Free Docker Tor v3 (.onion) permanent credentials."
    )
    parser.add_argument(
        "--client",
        default="alice",
        help="Consumer identifier for x25519 client auth and bootstrap virtual key (default: alice)",
    )
    parser.add_argument(
        "--models",
        default="limited-default,gemini-flash-lite",
        help="Comma-separated allowed models for BOOTSTRAP_VIRTUAL_KEY (default: limited-default,gemini-flash-lite)",
    )
    parser.add_argument(
        "--rpm",
        type=int,
        default=15,
        help="Requests-per-minute quota for BOOTSTRAP_VIRTUAL_KEY (default: 15)",
    )
    parser.add_argument(
        "--budget",
        type=int,
        default=50000,
        help="Cumulative token budget for BOOTSTRAP_VIRTUAL_KEY (default: 50000)",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=1024,
        help="Max output tokens per request (default: 1024)",
    )
    parser.add_argument(
        "--max-input-chars",
        type=int,
        default=16000,
        help="Max input characters per request (default: 16000)",
    )
    parser.add_argument(
        "--out-dir",
        default="./tor_clients",
        help="Directory to write <client>.auth_private and <client>.auth (default: ./tor_clients)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    args = parser.parse_args(argv)

    bundle = generate_render_onion_bundle(
        client_name=args.client,
        allowed_models=args.models,
        rpm_limit=args.rpm,
        token_budget=args.budget,
        max_tokens=args.max_tokens,
        max_input_chars=args.max_input_chars,
    )

    out_path = Path(args.out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    priv_file = out_path / str(bundle["client_auth_filename"])
    auth_file = out_path / f"{bundle['client_name']}.auth"
    priv_file.write_text(
        str(bundle["client_auth_private_line"]) + "\n", encoding="utf-8"
    )
    auth_file.write_text(
        str(bundle["TOR_CLIENT_AUTH_LINE"]) + "\n", encoding="utf-8"
    )

    if args.json:
        print(json.dumps(bundle, indent=2))
        return 0

    print("==============================================================================")
    print("=== Model-Gate Render Free Docker Tor v3 (.onion) Secret Bundle ===")
    print("==============================================================================")
    print(f"Permanent .onion URL : http://{bundle['onion_hostname']}/v1")
    print(f"Consumer Auth File   : {priv_file}")
    print(f"Virtual Consumer Key : {bundle['BOOTSTRAP_VIRTUAL_KEY']}")
    print("")
    print("--- Paste into Render -> Environment Variables ---")
    print("GEMINI_API_KEY=<YOUR_REAL_GEMINI_API_KEY>")
    print(f"KEY_HASH_PEPPER={bundle['KEY_HASH_PEPPER']}")
    print(f"ADMIN_MASTER_KEY={bundle['ADMIN_MASTER_KEY']}")
    print(f"TOR_HS_ED25519_SECRET_B64={bundle['TOR_HS_ED25519_SECRET_B64']}")
    print(f"TOR_HS_ED25519_PUBLIC_B64={bundle['TOR_HS_ED25519_PUBLIC_B64']}")
    print(f"TOR_HS_HOSTNAME={bundle['TOR_HS_HOSTNAME']}")
    print(f"TOR_CLIENT_AUTH_LINE={bundle['TOR_CLIENT_AUTH_LINE']}")
    print(f"BOOTSTRAP_VIRTUAL_KEY={bundle['BOOTSTRAP_VIRTUAL_KEY']}")
    print(f"BOOTSTRAP_KEY_NAME={bundle['BOOTSTRAP_KEY_NAME']}")
    print(f"BOOTSTRAP_KEY_MODELS={bundle['BOOTSTRAP_KEY_MODELS']}")
    print(f"BOOTSTRAP_KEY_RPM={bundle['BOOTSTRAP_KEY_RPM']}")
    print(f"BOOTSTRAP_KEY_BUDGET={bundle['BOOTSTRAP_KEY_BUDGET']}")
    print(f"BOOTSTRAP_KEY_MAX_TOKENS={bundle['BOOTSTRAP_KEY_MAX_TOKENS']}")
    print(f"BOOTSTRAP_KEY_MAX_INPUT_CHARS={bundle['BOOTSTRAP_KEY_MAX_INPUT_CHARS']}")
    print("ENABLE_ADMIN_ROUTES=false")
    print("HIDE_HEALTH_DETAILS=true")
    print("CORS_ALLOW_ORIGINS=none")
    print("")
    print("--- Consumer Verification Command (via local Tor SOCKS5h) ---")
    print("  curl --socks5-hostname 127.0.0.1:9050 \\")
    print(f"    -H \"Authorization: Bearer {bundle['BOOTSTRAP_VIRTUAL_KEY']}\" \\")
    print(f"    \"http://{bundle['onion_hostname']}/v1/models\"")
    print("==============================================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
