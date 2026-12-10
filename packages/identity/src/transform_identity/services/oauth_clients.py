"""OAuth client registration and secret verification.

This module owns the *client* half of the authorization server:

* dynamic registration (:func:`create_client`) for public clients;
* exact redirect-URI matching;
* confidential-client secret hashing/verification.

A client secret is a machine-generated high-entropy value, not a user password, but it is
still stored only as a slow hash (Argon2id via :mod:`transform_identity.security.passwords`)
so a database leak cannot be replayed.  A legacy SHA-256 digest is also accepted on
verification so rows written by an older importer keep working.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Iterable, Sequence
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from transform_identity_client import scopes as scope_catalog

from transform_identity.models import OAuthClientModel
from transform_identity.security.passwords import hash_password_async, verify_password

#: Scopes implied when a request asks for none.  They are always filtered against the
#: client's registration before use.  ``offline_access`` is deliberately not a default:
#: it is a request marker, not a capability.
DEFAULT_SCOPES: tuple[str, ...] = (
    scope_catalog.OPENID,
    scope_catalog.PROFILE,
    scope_catalog.EMAIL,
)

#: Authentication methods that carry a shared secret. ``none`` means a public client.
CONFIDENTIAL_AUTH_METHODS: frozenset[str] = frozenset(
    {"client_secret_basic", "client_secret_post"}
)
PUBLIC_AUTH_METHOD = "none"

_ALLOWED_REDIRECT_SCHEMES = frozenset({"http", "https"})
_MAX_SCOPES = 64


def validate_redirect_uri(uri: str) -> str:
    """Return ``uri`` if it is a usable OAuth redirect target, else raise ``ValueError``.

    Only absolute ``http``/``https`` URLs are accepted and fragments are rejected: a
    fragment can never reach the server, so a registration that relies on one would
    silently drop the authorization response.
    """
    if not isinstance(uri, str):
        raise ValueError("redirect_uri must be a string")
    candidate = uri.strip()
    if not candidate:
        raise ValueError("redirect_uri must not be empty")
    parts = urlsplit(candidate)
    if parts.scheme.lower() not in _ALLOWED_REDIRECT_SCHEMES:
        raise ValueError("redirect_uri must use http or https")
    if not parts.netloc:
        raise ValueError("redirect_uri must be absolute")
    if parts.fragment:
        raise ValueError("redirect_uri must not contain a fragment")
    return candidate


def validate_redirect_uris(uris: Iterable[str]) -> list[str]:
    cleaned = [validate_redirect_uri(uri) for uri in uris]
    if not cleaned:
        raise ValueError("at least one redirect_uri is required")
    return list(dict.fromkeys(cleaned))


def registered_scopes(client: OAuthClientModel) -> list[str]:
    """The scopes a client registered for, in request order."""
    return [value for value in (client.scope or "").split() if value]


def normalize_scopes_for_client(
    client: OAuthClientModel,
    requested: Iterable[str] | Sequence[str] | None,
    *,
    default: Sequence[str] = DEFAULT_SCOPES,
) -> list[str]:
    """Filter requested scopes against the client's registration.

    Unregistered / unknown values are **dropped** rather than widened (the requirement for
    re-consent), never silently replaced with a broader default.  When nothing is requested
    the conservative :data:`DEFAULT_SCOPES` that the client is registered for are used.
    """
    raw = [value.strip() for value in (requested or ()) if value and value.strip()]
    allowed = registered_scopes(client)
    allowed_set = set(allowed)

    if raw:
        if allowed_set:
            return _dedupe([value for value in raw if value in allowed_set])
        return _dedupe(raw)

    if allowed_set:
        intersection = [value for value in default if value in allowed_set]
        return intersection if intersection else allowed[:_MAX_SCOPES]
    return list(default)


def redirect_uri_is_registered(client: OAuthClientModel, redirect_uri: str) -> bool:
    """Exact-match a redirect URI against the registered set.

    Exact matching (not prefix/suffix) is the point: a looser match turns an open
    redirector into a token-theft primitive.
    """
    return redirect_uri in {str(uri) for uri in (client.redirect_uris or ())}


async def get_client(db: AsyncSession, client_id: str) -> OAuthClientModel | None:
    if not client_id:
        return None
    return await db.get(OAuthClientModel, client_id)


async def _client_id_exists(db: AsyncSession, client_id: str) -> bool:
    result = await db.execute(
        select(OAuthClientModel.client_id).where(OAuthClientModel.client_id == client_id)
    )
    return result.scalar_one_or_none() is not None


def _generate_client_id() -> str:
    return f"tc_{secrets.token_urlsafe(18)}"


def _normalize_auth_method(value: str | None) -> str:
    method = (value or PUBLIC_AUTH_METHOD).strip() or PUBLIC_AUTH_METHOD
    if method == "none" or method in CONFIDENTIAL_AUTH_METHODS:
        return method
    raise ValueError(f"unsupported token_endpoint_auth_method {value!r}")


async def create_client(
    db: AsyncSession,
    *,
    client_name: str,
    redirect_uris: list[str],
    scopes: list[str],
    token_endpoint_auth_method: str = PUBLIC_AUTH_METHOD,
    is_first_party: bool = False,
    client_id: str | None = None,
    client_secret: str | None = None,
    grant_types: Sequence[str] | None = None,
    response_types: Sequence[str] | None = None,
    scope: str | None = None,
) -> tuple[OAuthClientModel, str | None]:
    """Register a client and return ``(model, plaintext_secret_or_none)``.

    The plaintext secret is returned exactly once, here.  Only a hash is persisted.
    """
    name = (client_name or "").strip()
    if not name:
        raise ValueError("client_name is required")
    if len(name) > 200:
        raise ValueError("client_name is too long")

    cleaned_redirects = validate_redirect_uris(redirect_uris)
    method = _normalize_auth_method(token_endpoint_auth_method)

    scope_values = _dedupe(
        [value.strip() for value in (scopes or []) if value and value.strip()]
    )
    if len(scope_values) > _MAX_SCOPES:
        raise ValueError("too many scopes")
    scope_string = scope if scope is not None else " ".join(scope_values)

    plaintext_secret: str | None = None
    secret_hash: str | None = None
    if method in CONFIDENTIAL_AUTH_METHODS:
        plaintext_secret = client_secret or secrets.token_urlsafe(32)
        if len(plaintext_secret) < 16:
            raise ValueError("client_secret is too short")
        secret_hash = await hash_password_async(plaintext_secret)

    if client_id is None:
        client_id = _generate_client_id()
        while await _client_id_exists(db, client_id):
            client_id = _generate_client_id()
    elif await _client_id_exists(db, client_id):
        raise ValueError("client_id already exists")

    client = OAuthClientModel(
        client_id=client_id,
        client_secret_hash=secret_hash,
        client_name=name,
        redirect_uris=cleaned_redirects,
        grant_types=list(grant_types or ["authorization_code", "refresh_token"]),
        response_types=list(response_types or ["code"]),
        scope=scope_string,
        token_endpoint_auth_method=method,
        is_first_party=is_first_party,
    )
    db.add(client)
    await db.flush()
    return client, plaintext_secret


def verify_client_secret(client: OAuthClientModel, secret: str) -> bool:
    """Constant-time-ish verification of a confidential client's secret.

    ``security.passwords.verify_password`` already uses a constant-time comparison inside
    Argon2.  For the legacy SHA-256 representation we compare digests with
    :func:`hmac.compare_digest`.
    """
    stored = client.client_secret_hash
    if not stored or not secret:
        return False
    if stored.startswith("$argon2"):
        try:
            return verify_password(secret, stored)
        except Exception:  # pragma: no cover - malformed hash must just fail closed
            return False
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return hmac.compare_digest(stored, digest)


def _dedupe(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result
