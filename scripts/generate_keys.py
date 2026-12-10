#!/usr/bin/env python3
"""Generate a signing key for the identity service's ``JWT_KEYS`` value.

The identity service expects ``JWT_KEYS`` (or ``JWT_KEYS_FILE``) to be a JSON
list of signing keys::

    [
      {
        "kid": "2026-12-primary",
        "alg": "RS256",
        "private_key_pem": "-----BEGIN PRIVATE KEY-----\\n...",
        "active": true
      }
    ]

Exactly one key must be ``active``; every key is published in JWKS so an old
key can keep verifying tokens while a new key signs.

Usage
-----
    # Print a JSON list to stdout (safe default: nothing is written to disk).
    python scripts/generate_keys.py

    # Choose the algorithm / key id.
    python scripts/generate_keys.py --alg ES256 --kid 2026-12-primary

    # Explicitly write to a path outside the repository (mode 0600).
    python scripts/generate_keys.py --output /run/secrets/jwt-keys.json

    # CI helper used by .github/workflows/ci.yml:
    python scripts/generate_keys.py --json-only > /tmp/keys.json

The private key is NEVER written into the repository unless ``--force`` is
passed together with ``--output`` — private keys must live in a secret store
(Render secret file, Docker secret, ``JWT_KEYS`` env var, ...).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

try:  # cryptography is a runtime dependency of the identity package.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
except ImportError:  # pragma: no cover - exercised only with a broken env
    sys.stderr.write(
        "error: the 'cryptography' package is required. Run this with "
        "'uv run python scripts/generate_keys.py'.\n"
    )
    raise SystemExit(2)

REPO_ROOT = Path(__file__).resolve().parents[1]

SUPPORTED_ALGORITHMS = ("RS256", "ES256")


def generate_private_key(alg: str):
    """Return a cryptography private key for the requested JWT algorithm."""
    if alg == "RS256":
        # RS256 requires >= 2048-bit RSA; production validation rejects shorter.
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if alg == "ES256":
        # ES256 is defined over NIST P-256.
        return ec.generate_private_key(ec.SECP256R1())
    raise ValueError(f"unsupported algorithm: {alg}")


def private_key_pem(private_key) -> str:
    """Serialise an unencrypted PKCS#8 PEM (PyJWT/cryptography compatible)."""
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pem.decode("utf-8")


def default_kid(alg: str) -> str:
    month = datetime.now(timezone.utc).strftime("%Y-%m")
    return f"{month}-{alg.lower()}-{secrets.token_hex(4)}"


def build_key(alg: str, kid: str) -> dict:
    key = generate_private_key(alg)
    return {
        "kid": kid,
        "alg": alg,
        "private_key_pem": private_key_pem(key),
        "active": True,
    }


def _path_is_inside_repo(path: Path) -> bool:
    try:
        path.resolve().relative_to(REPO_ROOT.resolve())
    except ValueError:
        return False
    return True


def _write_secret(path: Path, payload: str) -> None:
    # Create with 0600 from the start; never leave a world-readable window.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)
        if not payload.endswith("\n"):
            handle.write("\n")
    os.chmod(path, 0o600)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a JWT signing key for the identity service.",
    )
    parser.add_argument(
        "--alg",
        choices=SUPPORTED_ALGORITHMS,
        default="RS256",
        help="JWT signing algorithm (default: RS256).",
    )
    parser.add_argument(
        "--kid",
        default=None,
        help="Key id recorded in the JWT header. Default: <YYYY-MM>-<alg>-<hex>.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write the JSON list to this file (mode 0600) instead of stdout.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow --output inside the repository (NOT recommended).",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Emit only the JSON document on stdout (no human-readable notice).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    kid = args.kid or default_kid(args.alg)
    key = build_key(args.alg, kid)
    payload = json.dumps([key], indent=2)

    if args.output is not None:
        target = args.output
        if _path_is_inside_repo(target) and not args.force:
            sys.stderr.write(
                "error: refusing to write a private key inside the repository "
                f"({target}). Write to a secret store or pass --force if you "
                "really mean it.\n"
            )
            return 2
        target.parent.mkdir(parents=True, exist_ok=True)
        _write_secret(target, payload)
        if not args.json_only:
            sys.stderr.write(f"wrote 1 {args.alg} key (kid={kid}) to {target}\n")
        return 0

    # Default: stdout only, nothing persisted.
    sys.stdout.write(payload + "\n")
    if not args.json_only:
        sys.stderr.write(
            f"generated 1 {args.alg} key (kid={kid}); kept in memory — set it "
            "as JWT_KEYS or write it to a secret file. Do not commit it.\n"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
