"""Trust of gateway-attested ``X-Auth-*`` headers.

The perimeter gateway is the only trusted writer of these headers. Downstream
accepts them solely when ``X-Gateway-Auth`` matches the shared secret in
constant time; the method must be ``api_key`` and the subject must be a positive
integer. Profile headers (for example ``X-Auth-Email``) are never read.
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from .errors import InvalidTokenError
from .models import Principal
from .scopes import normalize_scopes

if TYPE_CHECKING:
    from starlette.requests import Request

SUBJECT_HEADER = "X-Auth-Subject"
KEY_ID_HEADER = "X-Auth-Key-Id"
METHOD_HEADER = "X-Auth-Method"
SCOPES_HEADER = "X-Auth-Scopes"
GATEWAY_HEADER = "X-Gateway-Auth"

_GATEWAY_METHOD = "api_key"


def gateway_principal(
    request: Request,
    shared_secret: str | None,
    *,
    require_secret: bool = True,
) -> Principal | None:
    """Return the gateway-attested API-key principal, or ``None``.

    ``None`` means no gateway authentication was attempted: either the headers
    are absent, or gateway trust is disabled with ``require_secret=False`` (in
    which case ``X-Auth-*`` headers are ignored outright and the caller must
    fall back to bearer verification).

    Any present gateway header is treated as an authentication attempt. A
    missing/invalid secret, a method other than ``api_key``, or a non-integer
    subject raises :class:`InvalidTokenError`; the caller must not silently fall
    back to another identity in that case.
    """
    headers = request.headers
    subject_raw = _get_header(headers, SUBJECT_HEADER)
    key_id = _get_header(headers, KEY_ID_HEADER)
    method = _get_header(headers, METHOD_HEADER)
    scopes_raw = _get_header(headers, SCOPES_HEADER)
    assertion = _get_header(headers, GATEWAY_HEADER)

    if all(value is None for value in (subject_raw, key_id, method, scopes_raw, assertion)):
        return None

    if not require_secret:
        # Gateway trust is explicitly disabled: ignore the headers entirely.
        return None

    if not shared_secret or not assertion:
        raise InvalidTokenError("gateway assertion is missing")
    if not hmac.compare_digest(assertion.encode("utf-8"), shared_secret.encode("utf-8")):
        raise InvalidTokenError("gateway assertion is invalid")

    if method != _GATEWAY_METHOD:
        raise InvalidTokenError("gateway authentication method is invalid")

    subject = _parse_subject(subject_raw)
    scopes = frozenset(normalize_scopes(scopes_raw))
    claims: dict[str, Any] = {
        "sub": str(subject),
        "method": _GATEWAY_METHOD,
        "scope": " ".join(normalize_scopes(scopes_raw)),
    }
    if key_id:
        claims["key_id"] = key_id

    return Principal(
        id=subject,
        scopes=scopes,
        method="api_key",
        raw_claims=claims,
    )


def _get_header(headers: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive header lookup that also works with plain mappings."""
    value = headers.get(name)
    if value is not None:
        return value
    lowered = name.lower()
    for key, candidate in headers.items():
        if key.lower() == lowered:
            return candidate
    return None


def _parse_subject(value: str | None) -> int:
    if value is None:
        raise InvalidTokenError("gateway subject is missing")
    try:
        subject = int(value.strip())
    except (AttributeError, ValueError):
        raise InvalidTokenError("gateway subject is invalid") from None
    if subject <= 0:
        raise InvalidTokenError("gateway subject is invalid")
    return subject
