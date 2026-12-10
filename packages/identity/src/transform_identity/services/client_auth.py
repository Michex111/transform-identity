"""OAuth client authentication (token, revocation and introspection endpoints).

The transport passes the raw ``Authorization`` header; everything else —
Basic parsing, secret verification, the public-client rule and the constant-time
gateway-client comparison — lives here so it is reusable and testable without
an HTTP request.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
from urllib.parse import unquote_plus

from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.config import Settings, get_settings
from transform_identity.models import OAuthClientModel
from transform_identity.services import oauth_clients
from transform_identity.services.oauth_errors import OAuthError

BASIC_CHALLENGE = {"WWW-Authenticate": 'Basic realm="oauth"'}


def parse_basic_auth(header: str) -> tuple[str, str] | None:
    scheme, _, encoded = header.partition(" ")
    if scheme.lower() != "basic" or not encoded:
        return None
    try:
        decoded = base64.b64decode(encoded.strip(), validate=True).decode("utf-8")
    except ValueError:
        return None
    client_id, separator, secret = decoded.partition(":")
    if not separator:
        return None
    # RFC 6749 §2.3.1: form-encode before Base64, so '+' and '/' are percent-encoded.
    return unquote_plus(client_id), unquote_plus(secret)


def _invalid_client() -> OAuthError:
    return OAuthError(
        "invalid_client",
        "Client authentication failed.",
        status_code=401,
        headers=BASIC_CHALLENGE,
    )


class OAuthClientAuthenticator:
    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    def _credentials(
        self,
        authorization_header: str,
        *,
        form_client_id: str | None,
        form_client_secret: str | None,
    ) -> tuple[str, str]:
        basic = parse_basic_auth(authorization_header)
        if basic is not None:
            client_id, secret = basic
            if (form_client_id and form_client_id != client_id) or form_client_secret:
                raise _invalid_client()
            return client_id, secret
        return form_client_id or "", form_client_secret or ""

    async def authenticate(
        self,
        db: AsyncSession,
        *,
        authorization_header: str,
        form_client_id: str | None,
        form_client_secret: str | None,
        require_secret: bool,
    ) -> OAuthClientModel:
        client_id, secret = self._credentials(
            authorization_header,
            form_client_id=form_client_id,
            form_client_secret=form_client_secret,
        )
        client = await oauth_clients.get_client(db, client_id)
        if client is None:
            raise _invalid_client()

        if client.client_secret_hash:
            # Argon2 verification is CPU-bound; keep it off the event loop.
            if not secret or not await asyncio.to_thread(
                oauth_clients.verify_client_secret, client, secret
            ):
                raise _invalid_client()
        elif require_secret:
            # Public clients cannot use client_credentials.
            raise _invalid_client()

        return client

    async def authenticate_introspection(
        self, db: AsyncSession, *, authorization_header: str
    ) -> None:
        """RFC 7662 caller auth: the configured gateway client or any confidential client."""
        basic = parse_basic_auth(authorization_header)
        if basic is None:
            raise _invalid_client()
        client_id, secret = basic
        if client_id == self._settings.INTROSPECTION_CLIENT_ID:
            expected = self._settings.INTROSPECTION_CLIENT_SECRET.get_secret_value()
            if hmac.compare_digest(secret, expected):
                return
            raise _invalid_client()

        client = await oauth_clients.get_client(db, client_id)
        if client is None or not client.client_secret_hash:
            raise _invalid_client()
        if not await asyncio.to_thread(oauth_clients.verify_client_secret, client, secret):
            raise _invalid_client()
