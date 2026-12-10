"""Wire schemas for the OAuth 2.1 / OpenID Connect surface.

These models describe what leaves the service.  Requests to the authorize/token
endpoints are form-encoded (parsed as FastAPI ``Form`` parameters); only dynamic
client registration is JSON (RFC 7591).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class TokenResponse(BaseModel):
    """RFC 6749 §5.1 success response (plus OIDC ``id_token``)."""

    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    refresh_token: str | None = None
    id_token: str | None = None
    scope: str | None = None


class UserInfoResponse(BaseModel):
    """OIDC userinfo.  Only claims the account actually holds are populated."""

    sub: str
    username: str | None = None
    email: str | None = None
    email_verified: bool = False
    phone_number: str | None = None
    phone_verified: bool = False


class IntrospectionResponse(BaseModel):
    """RFC 7662 token introspection.

    ``active`` is the only required member; everything else is optional and omitted when
    inactive.  The service returns plain dicts so API-key payloads from the auth
    workstream pass through unchanged; this model documents the JWT shape.
    """

    active: bool
    token_type: str | None = None
    sub: str | None = None
    client_id: str | None = None
    scope: str | None = None
    username: str | None = None
    exp: int | None = None
    iat: int | None = None
    iss: str | None = None
    aud: str | list[str] | None = None
    token_use: str | None = None


class ClientRegistrationRequest(BaseModel):
    """RFC 7591 dynamic client registration request (public clients only)."""

    client_name: str = Field(min_length=1, max_length=200)
    redirect_uris: list[str] = Field(min_length=1)
    token_endpoint_auth_method: str | None = None
    grant_types: list[str] | None = None
    response_types: list[str] | None = None
    scope: str | None = None


class ClientRegistrationResponse(BaseModel):
    """RFC 7591 §3.2.1 response.  Public clients get no secret."""

    client_id: str
    client_id_issued_at: int
    client_name: str
    redirect_uris: list[str]
    grant_types: list[str]
    response_types: list[str]
    token_endpoint_auth_method: str
    scope: str | None = None
    client_secret: str | None = None


class AuthorizationServerMetadata(BaseModel):
    """Discovery document (RFC 8414 + OIDC Discovery)."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    userinfo_endpoint: str
    jwks_uri: str
    introspection_endpoint: str
    revocation_endpoint: str
    registration_endpoint: str
    response_types_supported: list[str]
    response_modes_supported: list[str]
    grant_types_supported: list[str]
    code_challenge_methods_supported: list[str]
    id_token_signing_alg_values_supported: list[str]
    token_endpoint_auth_methods_supported: list[str]
    scopes_supported: list[str]
    claims_supported: list[str]
    subject_types_supported: list[str]
    extras: dict[str, Any] = Field(default_factory=dict, exclude=True)
