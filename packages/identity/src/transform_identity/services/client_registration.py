"""Dynamic OAuth client registration (public clients only)."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.models import OAuthClientModel
from transform_identity.ports import RateLimiterPort
from transform_identity.schemas.oidc import ClientRegistrationRequest
from transform_identity.services import oauth_clients
from transform_identity.services.oauth_clients import (
    DEFAULT_SCOPES,
    validate_redirect_uris,
)
from transform_identity.services.oauth_errors import OAuthError


class ClientRegistrationService:
    def __init__(self, rate_limiter: RateLimiterPort) -> None:
        self._rate_limiter = rate_limiter

    async def register(
        self, db: AsyncSession, *, host: str, body: Any
    ) -> OAuthClientModel:
        if not self._rate_limiter.allow(host):
            raise OAuthError(
                "temporarily_unavailable",
                "Too many registration requests; retry later.",
                status_code=429,
            )

        try:
            payload = ClientRegistrationRequest.model_validate(body)
        except ValidationError:
            raise OAuthError(
                "invalid_client_metadata", "Invalid client metadata."
            ) from None

        method = (payload.token_endpoint_auth_method or "none").strip() or "none"
        if method != "none":
            raise OAuthError(
                "invalid_client_metadata",
                "Dynamic registration is limited to public clients.",
            )

        requested_grant_types = set(
            payload.grant_types or ["authorization_code", "refresh_token"]
        )
        if not requested_grant_types.issubset({"authorization_code", "refresh_token"}):
            raise OAuthError(
                "invalid_client_metadata",
                "The requested grant types are not supported.",
            )

        requested_response_types = set(payload.response_types or ["code"])
        if not requested_response_types.issubset({"code"}):
            raise OAuthError(
                "invalid_client_metadata",
                "The requested response types are not supported.",
            )

        try:
            redirects = validate_redirect_uris(payload.redirect_uris)
        except ValueError:
            raise OAuthError(
                "invalid_redirect_uri", "redirect_uris are invalid."
            ) from None

        scopes = [value for value in (payload.scope or "").split() if value] or list(
            DEFAULT_SCOPES
        )
        try:
            client, _ = await oauth_clients.create_client(
                db,
                client_name=payload.client_name,
                redirect_uris=redirects,
                scopes=scopes,
                token_endpoint_auth_method="none",
                is_first_party=False,
                grant_types=payload.grant_types,
                response_types=payload.response_types,
                scope=" ".join(scopes),
            )
        except ValueError:
            raise OAuthError(
                "invalid_client_metadata", "Invalid client metadata."
            ) from None

        await db.commit()
        return client
