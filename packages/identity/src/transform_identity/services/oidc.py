"""OAuth 2.1 authorization-server rules: PKCE, codes, tokens, introspection.

The router is deliberately thin: every decision about *whether* a request may produce a
token lives here.  The invariants this module protects:

* **PKCE S256 only.**  A verifier is checked against the S256 challenge in constant time.
* **Codes are single-use and hashed.**  Only the SHA-256 digest is stored; redemption marks
  the row used before a token is signed, so a replay looks exactly like an unknown code.
* **Everything is bound.**  A code records its client, exact redirect URI and RFC 8707
  resource; redemption must present the same values.
* **Refresh tokens rotate.**  A rotated token is dead; replaying it revokes the whole family.
  When :mod:`transform_identity.services.refresh_tokens` exists (identity-auth workstream)
  it is used; otherwise an equivalent implementation lives here so the OIDC workstream is
  testable in isolation.
* **Access tokens are JWTs.**  ``aud`` is the resource indicator or the configured default,
  ``scope`` is a space-separated string, ``client_id`` identifies the caller and
  ``token_use="access"``.  ID tokens use ``aud=client_id`` and carry ``nonce``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import jwt as pyjwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from transform_identity_client import scopes as scope_catalog

from transform_identity.config import get_settings
from transform_identity.models import (
    OAuthAuthorizationCodeModel,
    OAuthClientModel,
    OAuthGrantModel,
    OAuthTokenModel,
    UserModel,
)
from transform_identity.security.exceptions import InvalidGrantError, InvalidTokenError
from transform_identity.security.jwt import get_jwt_service
from transform_identity.security.tokens import as_aware, hash_token, token_is_expired
from transform_identity.services import api_keys, oauth_clients, users

try:  # Owned by the identity-auth workstream; optional until it merges.
    from transform_identity.services import refresh_tokens
except ImportError:  # pragma: no cover - exercised only before the auth workstream merges
    refresh_tokens = None  # type: ignore[assignment]

from transform_identity.services.grants import (
    get_grant,
    get_or_create_grant,
    is_grant_active,
    scopes_of,
    touch_grant,
)

#: Codes are short-lived by design; they are redeemed by a machine immediately.
AUTHORIZATION_CODE_TTL_SECONDS = 300

#: What discovery advertises.  Sourced from the shared client vocabulary so identity and
#: every downstream service describe the same scope names.
SUPPORTED_SCOPES: tuple[str, ...] = tuple(scope_catalog.ALL_SCOPES)

_PKCE_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_REFRESH_KIND = "refresh"
_REVOCATION_KIND = "revoked"


class OAuthError(Exception):
    """A protocol error carrying the RFC 6749 ``error`` shape.

    ``redirect_uri`` is set only when the redirect target has already been validated
    against the client registration; the authorize endpoint redirects the error back to the
    client in that case instead of rendering JSON.
    """

    def __init__(
        self,
        error: str,
        description: str | None = None,
        *,
        status_code: int = 400,
        redirect_uri: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(description or error)
        self.error = error
        self.description = description
        self.status_code = status_code
        self.redirect_uri = redirect_uri
        self.headers = headers or {}


@dataclass(frozen=True)
class AuthorizationView:
    """A validated authorization request, as shown on the consent screen."""

    client: OAuthClientModel
    redirect_uri: str
    scopes: tuple[str, ...]
    state: str | None
    code_challenge: str
    code_challenge_method: str
    resource: str | None
    nonce: str | None


@dataclass(frozen=True)
class RedeemedCode:
    grant: OAuthGrantModel
    scopes: tuple[str, ...]
    resource: str | None
    nonce: str | None
    subject: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _scope_string(scopes: Iterable[str]) -> str:
    return " ".join(value for value in scopes if value)


def _now() -> datetime:
    return datetime.now(UTC)


def build_redirect_uri(base: str, **params: str | None) -> str:
    """Append non-empty ``params`` to ``base``, preserving its existing query string."""
    parts = urlsplit(base)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update({key: value for key, value in params.items() if value is not None})
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    """RFC 7636 S256 verification.

    Rejects a verifier outside the 43..128 unreserved-character window before hashing, so
    malformed input is an error rather than a hash comparison that always fails for a
    reason the client cannot see.
    """
    if not code_verifier or not code_challenge:
        return False
    if not (43 <= len(code_verifier) <= 128):
        return False
    if any(char not in _PKCE_UNRESERVED for char in code_verifier):
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, code_challenge)


def _valid_code_challenge(value: str | None) -> bool:
    if not value or not (43 <= len(value) <= 128):
        return False
    return all(char in _PKCE_UNRESERVED for char in value)


def _unverified_claims(token: str) -> dict[str, Any]:
    try:
        payload = pyjwt.decode(
            token,
            options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
            algorithms=["RS256", "RS384", "ES256", "ES384"],
        )
    except pyjwt.InvalidTokenError as exc:
        raise InvalidTokenError("malformed token") from exc
    if not isinstance(payload, dict):
        raise InvalidTokenError("malformed token")
    return payload


def decode_access_token(token: str) -> dict[str, Any]:
    """Verify a signed access token.

    The audience is read from the *unverified* payload only to tell the verifier which
    value to check against; the signature and issuer are still required to validate, so a
    forged ``aud`` cannot pass.  This lets resource-indicator audiences (``aud=<resource>``)
    verify without widening the configured allowlist for every resource service.
    """
    if not token:
        raise InvalidTokenError("missing token")
    unverified = _unverified_claims(token)
    audience = unverified.get("aud")
    return get_jwt_service().decode(token, audience=audience, token_use="access")


def _resource_matches(stored: str | None, presented: str | None) -> bool:
    if not stored:
        return True
    if not presented:
        # Omitted resource binds to the code's original value (RFC 8707 allows omission
        # for clients that predate the parameter).
        return True
    return stored.strip() == presented.strip()


# ---------------------------------------------------------------------------
# Authorization request / consent
# ---------------------------------------------------------------------------


async def build_authorization_view(
    db: AsyncSession,
    *,
    client_id: str,
    redirect_uri: str,
    response_type: str,
    scope: str | None,
    code_challenge: str | None,
    code_challenge_method: str | None,
    resource: str | None,
    state: str | None = None,
    nonce: str | None = None,
) -> AuthorizationView:
    """Validate an authorization request and return what the consent screen may show."""
    client = await oauth_clients.get_client(db, client_id)
    if client is None:
        # Never reveal whether a client exists; an invalid redirect gets JSON, not a
        # redirect that could be used as an open redirector.
        raise OAuthError("invalid_request", "Unknown or invalid client.")

    if not redirect_uri or not oauth_clients.redirect_uri_is_registered(
        client, redirect_uri
    ):
        raise OAuthError("invalid_request", "Invalid redirect_uri.")

    if response_type != "code":
        raise OAuthError(
            "unsupported_response_type",
            "Only the authorization code flow is supported.",
            redirect_uri=redirect_uri,
        )

    if (code_challenge_method or "S256") != "S256" or not _valid_code_challenge(
        code_challenge
    ):
        raise OAuthError(
            "invalid_request",
            "PKCE with an S256 code_challenge is required.",
            redirect_uri=redirect_uri,
        )

    requested = [value for value in (scope or "").split() if value]
    scopes = oauth_clients.normalize_scopes_for_client(client, requested)
    if not scopes:
        raise OAuthError(
            "invalid_scope",
            "The requested scopes are not available to this client.",
            redirect_uri=redirect_uri,
        )

    return AuthorizationView(
        client=client,
        redirect_uri=redirect_uri,
        scopes=tuple(scopes),
        state=state,
        code_challenge=code_challenge or "",
        code_challenge_method="S256",
        resource=resource.strip() if resource else None,
        nonce=nonce,
    )


async def complete_authorization(
    db: AsyncSession,
    *,
    user: UserModel,
    view: AuthorizationView,
    approved_scopes: Sequence[str],
    decision: str,
) -> str:
    """Apply the user's consent decision and return the browser redirect target.

    ``approved_scopes`` is intersected with the scopes that were *shown* (``view.scopes``):
    a tampered consent form can narrow the request but never add a capability the user did
    not see.
    """
    if decision != "approve":
        return build_redirect_uri(
            view.redirect_uri,
            error="access_denied",
            error_description="The user denied the request.",
            state=view.state,
        )

    approved_set: set[str] = set()
    for value in approved_scopes:
        # Accept both repeated checkboxes (``scope=a&scope=b``) and a single
        # space-delimited field; the wire form of a scope list is space-delimited.
        approved_set.update(part for part in value.split() if part)
    approved = [value for value in view.scopes if value in approved_set]
    if not approved:
        return build_redirect_uri(
            view.redirect_uri,
            error="invalid_scope",
            error_description="No scopes were approved.",
            state=view.state,
        )

    try:
        grant = await get_or_create_grant(
            db,
            user=user,
            client=view.client,
            scopes=approved,
            resource=view.resource,
        )
    except InvalidGrantError:
        # The client registration changed between rendering and posting the form; nothing
        # valid remains to grant.  Fail closed with a protocol error, not a 500.
        return build_redirect_uri(
            view.redirect_uri,
            error="invalid_scope",
            error_description="No scopes were approved.",
            state=view.state,
        )
    code = await issue_authorization_code(
        db,
        user=user,
        client=view.client,
        grant=grant,
        scopes=approved,
        redirect_uri=view.redirect_uri,
        code_challenge=view.code_challenge,
        code_challenge_method=view.code_challenge_method,
        resource=view.resource,
        nonce=view.nonce,
    )
    return build_redirect_uri(view.redirect_uri, code=code, state=view.state)


async def issue_authorization_code(
    db: AsyncSession,
    *,
    user: UserModel,
    client: OAuthClientModel,
    grant: OAuthGrantModel,
    scopes: Sequence[str],
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str = "S256",
    resource: str | None = None,
    nonce: str | None = None,
) -> str:
    """Mint an opaque, single-use authorization code and store only its digest."""
    raw = secrets.token_urlsafe(32)
    now = _now()
    db.add(
        OAuthAuthorizationCodeModel(
            code_hash=hash_token(raw),
            grant_id=grant.id,
            client_id=client.client_id,
            subject=str(user.id),
            scopes=_scope_string(scopes),
            code_challenge=code_challenge,
            code_challenge_method="S256" if code_challenge_method == "S256" else "S256",
            redirect_uri=redirect_uri,
            resource=resource,
            nonce=nonce,
            expires_at=now + timedelta(seconds=AUTHORIZATION_CODE_TTL_SECONDS),
        )
    )
    await db.flush()
    return raw


# ---------------------------------------------------------------------------
# Token exchange
# ---------------------------------------------------------------------------


async def consume_authorization_code(
    db: AsyncSession,
    *,
    code: str,
    client: OAuthClientModel,
    redirect_uri: str | None,
    code_verifier: str | None,
    resource: str | None = None,
) -> RedeemedCode:
    """Validate and consume a code, returning the grant and scopes to issue.

    Any failure raises ``invalid_grant`` with one generic description: the caller must not
    be able to distinguish an unknown code from an expired, replayed or mis-bound one.
    """
    invalid = OAuthError(
        "invalid_grant", "The authorization code is invalid or expired."
    )
    if not code or not code_verifier:
        raise OAuthError("invalid_request", "code and code_verifier are required.")
    if not redirect_uri:
        raise OAuthError("invalid_request", "redirect_uri is required.")

    record = await db.get(OAuthAuthorizationCodeModel, hash_token(code))
    if record is None or record.used_at is not None:
        raise invalid
    if token_is_expired(record.expires_at):
        raise invalid
    if record.client_id != client.client_id:
        raise invalid
    if record.redirect_uri != redirect_uri:
        raise invalid
    if (record.code_challenge_method or "S256") != "S256":
        raise invalid
    if not verify_pkce_s256(code_verifier, record.code_challenge):
        raise invalid
    if not _resource_matches(record.resource, resource):
        raise invalid

    grant = await get_grant(db, record.grant_id)
    if grant is None or not await is_grant_active(grant):
        raise invalid
    if str(grant.user_id) != record.subject:
        raise invalid

    # Consent may have been narrowed after the code was minted: never issue more than the
    # grant currently holds.  A code that now grants nothing is as dead as a revoked one.
    grant_scope_set = set(scopes_of(grant))
    scopes = [value for value in (record.scopes or "").split() if value in grant_scope_set]
    if not scopes:
        raise invalid

    record.used_at = _now()
    await db.flush()

    return RedeemedCode(
        grant=grant,
        scopes=tuple(scopes),
        resource=record.resource or (resource.strip() if resource else None),
        nonce=record.nonce,
        subject=record.subject,
    )


async def exchange_authorization_code(
    db: AsyncSession,
    *,
    code: str,
    client: OAuthClientModel,
    redirect_uri: str | None,
    code_verifier: str | None,
    resource: str | None = None,
) -> dict[str, Any]:
    redeemed = await consume_authorization_code(
        db,
        code=code,
        client=client,
        redirect_uri=redirect_uri,
        code_verifier=code_verifier,
        resource=resource,
    )
    user = await _load_subject(db, redeemed.subject)
    if user is None:
        raise OAuthError("invalid_grant", "The authorization code is invalid or expired.")

    scopes = list(redeemed.scopes)
    return await _issue_tokens(
        db,
        user=user,
        client=client,
        grant=redeemed.grant,
        scopes=scopes,
        resource=redeemed.resource,
        nonce=redeemed.nonce,
        include_refresh=True,
        include_id="openid" in scopes,
    )


async def rotate_refresh_token(
    db: AsyncSession,
    *,
    refresh_token: str,
    client: OAuthClientModel,
    scopes: Sequence[str] | None = None,
    resource: str | None = None,
) -> dict[str, Any]:
    """Rotate a refresh token and return a fresh token bundle.

    The presented token is consumed before any token is signed.  Reusing a rotated token is
    an attack signal and revokes the whole family.
    """
    model, new_raw = await _rotate_refresh_core(
        db, refresh_token=refresh_token, client_id=client.client_id
    )

    grant = await get_grant(db, model.grant_id)
    if grant is None or not await is_grant_active(grant):
        raise OAuthError("invalid_grant", "The refresh token is no longer valid.")

    user = await _load_subject(db, model.subject)
    if user is None:
        raise OAuthError("invalid_grant", "The refresh token is no longer valid.")

    token_scopes = [value for value in (model.scopes or "").split() if value]
    if scopes:
        requested = oauth_clients.normalize_scopes_for_client(client, scopes)
        if not requested or not set(requested).issubset(set(token_scopes)):
            raise OAuthError(
                "invalid_scope", "The requested scopes exceed the original grant."
            )
        effective = requested
    else:
        effective = token_scopes

    grant_scope_set = set(scopes_of(grant))
    effective = [value for value in effective if value in grant_scope_set]
    if not effective:
        raise OAuthError("invalid_grant", "The refresh token is no longer valid.")

    if not _resource_matches(model.resource, resource):
        raise OAuthError("invalid_grant", "The resource does not match the original grant.")
    effective_resource = model.resource or (resource.strip() if resource else None)

    return await _issue_tokens(
        db,
        user=user,
        client=client,
        grant=grant,
        scopes=effective,
        resource=effective_resource,
        nonce=None,
        include_refresh=True,
        include_id="openid" in effective,
        refresh_raw=new_raw,
    )


async def issue_client_credentials_token(
    db: AsyncSession,
    *,
    client: OAuthClientModel,
    scope: str | None,
    resource: str | None,
) -> dict[str, Any]:
    """Machine-to-machine token for first-party / confidential clients.

    There is no user subject, so ``sub`` is ``"0"`` and ``username`` carries the client id;
    downstream services must treat ``client_id`` as the identity for such tokens.
    """
    requested = [value for value in (scope or "").split() if value]
    scopes = oauth_clients.normalize_scopes_for_client(client, requested)
    if not scopes:
        raise OAuthError("invalid_scope", "The requested scopes are not available.")
    settings = get_settings()
    issued = get_jwt_service().sign_access_token(
        user_id=0,
        username=client.client_id,
        email="",
        email_verified=False,
        scope=_scope_string(scopes),
        client_id=client.client_id,
        audience=resource.strip() if resource else None,
    )
    return {
        "access_token": issued.token,
        "token_type": "Bearer",
        "expires_in": settings.ACCESS_TOKEN_TTL_SECONDS,
        "scope": _scope_string(scopes),
    }


# ---------------------------------------------------------------------------
# Introspection / userinfo / revocation
# ---------------------------------------------------------------------------


async def introspect_token(
    db: AsyncSession,
    *,
    token: str,
    token_type_hint: str | None = None,
) -> dict[str, Any]:
    """RFC 7662 introspection for API keys, access JWTs and refresh tokens.

    Returns ``{"active": false}`` for anything unusable; never raises for an unknown token.
    """
    if not token:
        return {"active": False}

    api_key_prefix = f"{get_settings().API_KEY_PREFIX}_"
    if token_type_hint == "api_key" or token.startswith(api_key_prefix):
        try:
            result = await api_keys.introspect_api_key(db, token)
        except NotImplementedError:  # pragma: no cover - auth workstream not merged yet
            return {"active": False}
        if isinstance(result, dict) and result.get("active"):
            return result
        if token_type_hint == "api_key":
            return {"active": False}

    # Signed JWT (access or id).  ``decode_access_token`` enforces token_use="access".
    try:
        claims = decode_access_token(token)
    except InvalidTokenError:
        claims = None
    if claims is not None:
        if await _is_access_token_revoked(db, token):
            return {"active": False}
        # A pause/revoke is effective on the next introspection, not at token
        # expiry: the access token stays cryptographically valid, but a grant
        # that is no longer ACTIVE must not authorize anything.
        grant_id = claims.get("grant_id")
        if grant_id:
            grant = await get_grant(db, str(grant_id))
            if not await is_grant_active(grant):
                return {"active": False}
        return {
            "active": True,
            "token_type": "Bearer",
            "sub": claims.get("sub"),
            "client_id": claims.get("client_id"),
            "scope": claims.get("scope"),
            "username": claims.get("username"),
            "exp": claims.get("exp"),
            "iat": claims.get("iat"),
            "iss": claims.get("iss"),
            "aud": claims.get("aud"),
            "token_use": claims.get("token_use"),
            "grant_id": claims.get("grant_id"),
        }

    # Opaque refresh token.
    model = await db.get(OAuthTokenModel, hash_token(token))
    if (
        model is not None
        and model.kind == _REFRESH_KIND
        and model.revoked_at is None
        and model.rotated_at is None
        and not token_is_expired(model.expires_at)
    ):
        return {
            "active": True,
            "token_type": "refresh_token",
            "sub": model.subject,
            "client_id": model.client_id,
            "scope": model.scopes,
            "exp": int(as_aware(model.expires_at).timestamp()),
            "iat": int(as_aware(model.created_at).timestamp()),
        }
    return {"active": False}


async def userinfo(db: AsyncSession, *, token: str) -> dict[str, Any]:
    try:
        claims = decode_access_token(token)
    except InvalidTokenError as exc:
        raise OAuthError(
            "invalid_token",
            "The access token is invalid or expired.",
            status_code=401,
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from exc
    user = await _load_subject(db, str(claims.get("sub", "")))
    if user is None:
        raise OAuthError(
            "invalid_token",
            "The access token is invalid or expired.",
            status_code=401,
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )
    return {
        "sub": str(user.id),
        "username": user.username,
        "email": user.email,
        "email_verified": user.email_verified,
        "phone_number": user.phone_number,
        "phone_verified": user.phone_verified,
    }


async def revoke_token(
    db: AsyncSession,
    *,
    token: str,
    client: OAuthClientModel | None = None,
    token_type_hint: str | None = None,
) -> None:
    """Revoke an access JWT or a refresh token (RFC 7009).

    Unknown tokens are silently ignored, as the RFC requires.  Signed access tokens are
    stateless, so revocation records a digest in ``oauth_tokens`` that introspection checks.
    """
    if not token:
        return

    try:
        claims = _unverified_claims(token)
    except InvalidTokenError:
        claims = None

    if claims is not None:
        try:
            verified = decode_access_token(token)
        except InvalidTokenError:
            verified = None
        if verified is not None:
            token_client = verified.get("client_id")
            if client is not None and token_client not in (None, client.client_id):
                return
            await _revoke_access_token(db, token, verified)
            return

    # Opaque refresh token.  A client may only revoke its own token.
    if client is not None:
        existing = await db.get(OAuthTokenModel, hash_token(token))
        if existing is not None and existing.client_id != client.client_id:
            return
    try:
        await _revoke_refresh_core(db, token)
    except InvalidTokenError:
        return


# ---------------------------------------------------------------------------
# Internal: token issuance and refresh storage
# ---------------------------------------------------------------------------


async def _load_subject(db: AsyncSession, subject: str) -> UserModel | None:
    try:
        user_id = int(subject)
    except (TypeError, ValueError):
        return None
    user = await users.get_user_by_id(db, user_id)
    if user is None or not getattr(user, "is_active", False):
        return None
    return user


async def _issue_tokens(
    db: AsyncSession,
    *,
    user: UserModel,
    client: OAuthClientModel,
    grant: OAuthGrantModel,
    scopes: Sequence[str],
    resource: str | None,
    nonce: str | None,
    include_refresh: bool,
    include_id: bool,
    refresh_raw: str | None = None,
) -> dict[str, Any]:
    settings = get_settings()
    jwt_service = get_jwt_service()
    scope_string = _scope_string(scopes)

    access = jwt_service.sign_access_token(
        user_id=user.id,
        username=user.username,
        email=user.email,
        email_verified=user.email_verified,
        scope=scope_string,
        client_id=client.client_id,
        audience=resource.strip() if resource else None,
        token_version=user.token_version,
        grant_id=grant.id,
    )
    response: dict[str, Any] = {
        "access_token": access.token,
        "token_type": "Bearer",
        "expires_in": settings.ACCESS_TOKEN_TTL_SECONDS,
        "scope": scope_string,
    }

    if include_id and "openid" in scopes:
        id_token = jwt_service.sign_id_token(
            user_id=user.id,
            username=user.username,
            email=user.email,
            email_verified=user.email_verified,
            client_id=client.client_id,
            nonce=nonce,
            auth_time=int(time.time()),
            scope=scope_string,
        )
        response["id_token"] = id_token.token

    if include_refresh:
        if refresh_raw is None:
            refresh_raw = await _issue_refresh_core(
                db,
                grant=grant,
                user=user,
                client=client,
                scopes=scopes,
                resource=resource,
            )
        response["refresh_token"] = refresh_raw

    await touch_grant(db, grant)
    return response


# -- refresh-token compatibility layer -------------------------------------


async def _issue_refresh_core(
    db: AsyncSession,
    *,
    grant: OAuthGrantModel,
    user: UserModel,
    client: OAuthClientModel,
    scopes: Sequence[str],
    resource: str | None,
) -> str:
    scope_string = _scope_string(scopes)
    if refresh_tokens is not None:
        try:
            raw = await refresh_tokens.issue_refresh_token(
                db,
                user=user,
                client_id=client.client_id,
                scopes=scope_string,
                resource=resource,
            )
        except NotImplementedError:
            pass
        else:
            # The frozen refresh-token interface has no ``grant_id`` parameter (it serves
            # the SPA's non-OIDC tokens too), so bind the row to this grant here.  Rotation
            # copies the value forward, which is what lets token exchange re-check consent.
            row = await db.get(OAuthTokenModel, hash_token(raw))
            if row is not None and row.grant_id != grant.id:
                row.grant_id = grant.id
                await db.flush()
            return raw
    return await _fallback_issue_refresh(
        db,
        grant_id=grant.id,
        user_id=user.id,
        client_id=client.client_id,
        scope_string=scope_string,
        resource=resource,
    )


async def _rotate_refresh_core(
    db: AsyncSession, *, refresh_token: str, client_id: str
) -> tuple[OAuthTokenModel, str]:
    try:
        if refresh_tokens is None:
            raise NotImplementedError
        model, raw = await refresh_tokens.rotate_refresh_token(
            db, refresh_token, client_id=client_id
        )
    except NotImplementedError:
        try:
            return await _fallback_rotate_refresh(
                db, refresh_token=refresh_token, client_id=client_id
            )
        except InvalidTokenError as exc:
            raise OAuthError(
                "invalid_grant", "The refresh token is invalid or expired."
            ) from exc
    except InvalidTokenError as exc:
        raise OAuthError(
            "invalid_grant", "The refresh token is invalid or expired."
        ) from exc
    return model, raw


async def _revoke_refresh_core(db: AsyncSession, raw_token: str) -> None:
    try:
        if refresh_tokens is None:
            raise NotImplementedError
        await refresh_tokens.revoke_refresh_token(db, raw_token)
    except NotImplementedError:
        await _fallback_revoke_refresh(db, raw_token)


async def _fallback_issue_refresh(
    db: AsyncSession,
    *,
    grant_id: str,
    user_id: int,
    client_id: str,
    scope_string: str,
    resource: str | None,
    family_id: str | None = None,
) -> str:
    raw = secrets.token_urlsafe(32)
    now = _now()
    ttl = get_settings().REFRESH_TOKEN_TTL_DAYS
    db.add(
        OAuthTokenModel(
            token_hash=hash_token(raw),
            grant_id=grant_id,
            client_id=client_id,
            subject=str(user_id),
            kind=_REFRESH_KIND,
            scopes=scope_string,
            resource=resource,
            expires_at=now + timedelta(days=ttl),
            created_at=now,
            family_id=family_id or uuid.uuid4().hex,
        )
    )
    await db.flush()
    return raw


async def _fallback_rotate_refresh(
    db: AsyncSession, *, refresh_token: str, client_id: str
) -> tuple[OAuthTokenModel, str]:
    now = _now()
    model = await db.get(OAuthTokenModel, hash_token(refresh_token))
    if model is None or model.kind != _REFRESH_KIND or model.client_id != client_id:
        raise InvalidTokenError("refresh token is invalid")
    if model.rotated_at is not None:
        # Reuse of an already-rotated token: revoke every sibling issued from the same
        # family so a stolen copy cannot be walked forward.
        await _revoke_family(db, model.family_id, now)
        await db.flush()
        raise InvalidTokenError("refresh token reuse detected")
    if model.revoked_at is not None or token_is_expired(model.expires_at):
        raise InvalidTokenError("refresh token is expired or revoked")

    model.rotated_at = now
    model.revoked_at = now

    raw = secrets.token_urlsafe(32)
    ttl = get_settings().REFRESH_TOKEN_TTL_DAYS
    new_model = OAuthTokenModel(
        token_hash=hash_token(raw),
        grant_id=model.grant_id,
        client_id=model.client_id,
        subject=model.subject,
        kind=_REFRESH_KIND,
        scopes=model.scopes,
        resource=model.resource,
        expires_at=now + timedelta(days=ttl),
        created_at=now,
        family_id=model.family_id or uuid.uuid4().hex,
    )
    db.add(new_model)
    await db.flush()
    return new_model, raw


async def _revoke_family(db: AsyncSession, family_id: str | None, now: datetime) -> None:
    if not family_id:
        return
    result = await db.execute(
        select(OAuthTokenModel).where(
            OAuthTokenModel.family_id == family_id,
            OAuthTokenModel.revoked_at.is_(None),
        )
    )
    for token in result.scalars():
        token.revoked_at = now


async def _fallback_revoke_refresh(db: AsyncSession, raw_token: str) -> None:
    model = await db.get(OAuthTokenModel, hash_token(raw_token))
    if model is None or model.kind != _REFRESH_KIND or model.revoked_at is not None:
        return
    model.revoked_at = _now()
    await db.flush()


# -- access-token revocation (stateless JWT denylist) ----------------------


async def _is_access_token_revoked(db: AsyncSession, token: str) -> bool:
    row = await db.get(OAuthTokenModel, hash_token(token))
    return row is not None and row.kind == _REVOCATION_KIND


async def _revoke_access_token(
    db: AsyncSession, token: str, claims: dict[str, Any]
) -> None:
    digest = hash_token(token)
    if await db.get(OAuthTokenModel, digest) is not None:
        return
    now = _now()
    exp = claims.get("exp")
    try:
        if exp is None:
            raise ValueError("missing exp")
        expires_at = datetime.fromtimestamp(int(exp), UTC)
    except (TypeError, ValueError, OSError):
        expires_at = now + timedelta(seconds=get_settings().ACCESS_TOKEN_TTL_SECONDS)
    audience = claims.get("aud")
    resource = audience if isinstance(audience, str) else None
    db.add(
        OAuthTokenModel(
            token_hash=digest,
            grant_id="",
            client_id=str(claims.get("client_id") or ""),
            subject=str(claims.get("sub") or ""),
            kind=_REVOCATION_KIND,
            scopes=str(claims.get("scope") or ""),
            resource=resource,
            expires_at=expires_at,
            created_at=now,
            revoked_at=now,
        )
    )
    await db.flush()
