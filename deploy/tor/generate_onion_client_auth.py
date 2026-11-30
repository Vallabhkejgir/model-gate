"""Generate Tor v3 x25519 Client Authorization keypairs (.auth and .auth_private).

Tor v3 Client Authorization encrypts the Hidden Service descriptor on the Tor
HSDir hash ring so unauthorized scanners cannot discover introduction points
or initiate a rendezvous circuit.
"""

from __future__ import annotations

import argparse
import base64
import json
import secrets
import sys
from pathlib import Path
from typing import Dict, Optional, Tuple

_P = (1 << 255) - 19
_A24 = 121665


def _x25519_clamp(raw_32: bytes) -> int:
    b = bytearray(raw_32)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _x25519_scalarmult_base_pure(private_bytes: bytes) -> bytes:
    """RFC 7748 pure-Python Montgomery ladder on Curve25519 base point u=9."""
    k = _x25519_clamp(private_bytes)
    x_1 = 9
    x_2 = 1
    z_2 = 0
    x_3 = 9
    z_3 = 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        a = (x_2 + z_2) % _P
        aa = (a * a) % _P
        b = (x_2 - z_2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x_3 + z_3) % _P
        d = (x_3 - z_3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x_3 = pow(da + cb, 2, _P)
        z_3 = (x_1 * pow(da - cb, 2, _P)) % _P
        x_2 = (aa * bb) % _P
        z_2 = (e * (aa + _A24 * e)) % _P

    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2

    res = (x_2 * pow(z_2, _P - 2, _P)) % _P
    return res.to_bytes(32, "little")


def generate_x25519_keypair_b32(seed: Optional[bytes] = None) -> Tuple[str, str]:
    """Return (public_key_base32_52chars, private_key_base32_52chars) for Tor v3 Client Auth."""
    if seed is not None and len(seed) != 32:
        raise ValueError("Seed must be exactly 32 bytes.")

    raw_priv = seed if seed is not None else secrets.token_bytes(32)
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
        )
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
            PublicFormat,
        )

        priv_obj = X25519PrivateKey.from_private_bytes(raw_priv)
        raw_priv_out = priv_obj.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )
        raw_pub_out = priv_obj.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
    except Exception:
        clamped_int = _x25519_clamp(raw_priv)
        raw_priv_out = clamped_int.to_bytes(32, "little")
        raw_pub_out = _x25519_scalarmult_base_pure(raw_priv)

    pub_b32 = base64.b32encode(raw_pub_out).decode("ascii").rstrip("=")
    priv_b32 = base64.b32encode(raw_priv_out).decode("ascii").rstrip("=")
    return pub_b32, priv_b32


def build_tor_auth_records(
    client_name: str,
    onion_hostname: str = "<56-char-v3-onion-id>",
    seed: Optional[bytes] = None,
) -> Dict[str, str]:
    """Build Tor server .auth and client .auth_private strings for a given client."""
    clean_name = "".join(
        c for c in client_name.strip() if c.isalnum() or c in ("-", "_")
    )
    if not clean_name:
        raise ValueError("Client name must contain alphanumeric characters.")

    onion_id = onion_hostname.strip()
    if onion_id.endswith(".onion"):
        onion_id = onion_id[: -len(".onion")]

    pub_b32, priv_b32 = generate_x25519_keypair_b32(seed=seed)
    return {
        "client_name": clean_name,
        "onion_id": onion_id,
        "public_key_b32": pub_b32,
        "private_key_b32": priv_b32,
        "server_auth_filename": f"{clean_name}.auth",
        "server_auth_line": f"descriptor:x25519:{pub_b32}",
        "client_auth_filename": f"{clean_name}.auth_private",
        "client_auth_line": f"{onion_id}:descriptor:x25519:{priv_b32}",
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate Tor v3 x25519 Client Authorization credentials."
    )
    parser.add_argument(
        "--client",
        required=True,
        help="Client identifier (e.g. 'alice' -> alice.auth)",
    )
    parser.add_argument(
        "--onion",
        default="<56-char-v3-onion-id>",
        help="56-character v3 .onion address (with or without .onion suffix)",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Optional directory to write <client>.auth and <client>.auth_private files",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON",
    )
    args = parser.parse_args(argv)

    record = build_tor_auth_records(
        client_name=args.client, onion_hostname=args.onion
    )

    if args.out_dir:
        out_path = Path(args.out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        server_file = out_path / record["server_auth_filename"]
        client_file = out_path / record["client_auth_filename"]
        server_file.write_text(record["server_auth_line"] + "\n", encoding="utf-8")
        client_file.write_text(record["client_auth_line"] + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(record, indent=2))
    else:
        print(f"=== Tor v3 x25519 Client Authorization ({record['client_name']}) ===")
        print(f"Server file ({record['server_auth_filename']}):")
        print(f"  {record['server_auth_line']}")
        print(f"Client file ({record['client_auth_filename']}):")
        print(f"  {record['client_auth_line']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
