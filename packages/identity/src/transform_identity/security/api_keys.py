"""API-key format, parsing, and hashing.

New keys are ``tr_<8-char base32 prefix>_<43-char secret>``. The prefix is a non-secret lookup
hint (indexed) and the full key is stored only as a SHA-256 digest. Legacy ``tr_<43-char>`` keys
have no prefix and are found through the unique digest index.

SHA-256 is appropriate here for the same reason as one-time tokens: the secret is 256 bits of
CSPRNG output, so a fast digest is sufficient and keeps validation to one indexed lookup.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

KEY_PREFIX = "tr"
SECRET_BYTES = 32
PREFIX_BYTES = 5

_NEW_KEY_RE = re.compile(r"^tr_([A-Z2-7]{8})_([A-Za-z0-9_-]{43})$")
_LEGACY_KEY_RE = re.compile(r"^tr_([A-Za-z0-9_-]{43})$")


@dataclass(frozen=True)
class GeneratedAPIKey:
    plaintext: str
    key_prefix: str
    key_hash: str


def _random_prefix() -> str:
    return base64.b32encode(secrets.token_bytes(PREFIX_BYTES)).decode("ascii")


def generate_api_key(prefix: str = KEY_PREFIX) -> GeneratedAPIKey:
    key_prefix = f"{prefix}_{_random_prefix()}"
    plaintext = f"{key_prefix}_{secrets.token_urlsafe(SECRET_BYTES)}"
    return GeneratedAPIKey(
        plaintext=plaintext,
        key_prefix=key_prefix,
        key_hash=hash_api_key(plaintext),
    )


def parse_api_key(raw: str) -> tuple[str | None, str] | None:
    """Return ``(key_prefix, full_key)`` or ``None`` when the shape is invalid.

    A legacy key has no prefix and returns ``None`` in the first position. Parsing is
    deliberately strict: a malformed value never reaches a database query.
    """
    if not raw:
        return None
    match = _NEW_KEY_RE.match(raw)
    if match:
        return f"{KEY_PREFIX}_{match.group(1)}", raw
    if _LEGACY_KEY_RE.match(raw):
        return None, raw
    return None


def hash_api_key(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def hashes_match(candidate_hash: str, stored_hash: str) -> bool:
    return hmac.compare_digest(candidate_hash, stored_hash)


def display_prefix(key_prefix: str | None) -> str:
    """The non-secret value shown in the UI/API list response.

    New keys show their full ``tr_<8-char>`` prefix. Legacy rows (created before
    prefixing) have none and display ``tr_``, which is what the old API always
    returned — so a client that treats the field as an opaque label keeps
    working either way.
    """
    if not key_prefix:
        return f"{KEY_PREFIX}_"
    if key_prefix == KEY_PREFIX:
        return f"{KEY_PREFIX}_"
    return key_prefix
