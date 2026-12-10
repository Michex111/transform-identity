"""OIDC / OAuth discovery metadata and the public JWKS.

All three documents are unauthenticated by necessity: a client must read them before it
holds any credential.  They are excluded from the OpenAPI schema, which documents the
product API rather than the protocol surface.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from transform_identity.config import get_settings
from transform_identity.security.jwt import get_jwt_service
from transform_identity.services.oidc import SUPPORTED_SCOPES

router = APIRouter(tags=["oidc"], include_in_schema=False)

_CACHE_CONTROL = {"Cache-Control": "public, max-age=300"}


def _issuer() -> str:
    return get_settings().IDENTITY_ISSUER.rstrip("/")


def _signing_algorithms() -> list[str]:
    algorithms = {
        key.get("alg")
        for key in get_jwt_service().jwks().get("keys", [])
        if isinstance(key, dict) and key.get("alg")
    }
    return sorted(str(algorithm) for algorithm in algorithms)


def authorization_server_metadata() -> dict[str, Any]:
    """RFC 8414 + OpenID Discovery metadata for this issuer."""
    issuer = _issuer()
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/oauth/authorize",
        "token_endpoint": f"{issuer}/oauth/token",
        "userinfo_endpoint": f"{issuer}/oauth/userinfo",
        "jwks_uri": f"{issuer}/.well-known/jwks.json",
        "introspection_endpoint": f"{issuer}/oauth/introspect",
        "revocation_endpoint": f"{issuer}/oauth/revoke",
        "registration_endpoint": f"{issuer}/oauth/register",
        "scopes_supported": list(SUPPORTED_SCOPES),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            "client_credentials",
        ],
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": _signing_algorithms(),
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
            "none",
        ],
        "subject_types_supported": ["public"],
        "claims_supported": [
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "nbf",
            "jti",
            "auth_time",
            "nonce",
            "azp",
            "token_use",
            "client_id",
            "scope",
            "username",
            "email",
            "email_verified",
            "phone_number",
            "phone_verified",
        ],
        "claims_parameter_supported": False,
        "request_parameter_supported": False,
        "request_uri_parameter_supported": False,
    }


@router.get("/.well-known/openid-configuration")
async def openid_configuration() -> JSONResponse:
    return JSONResponse(authorization_server_metadata(), headers=_CACHE_CONTROL)


@router.get("/.well-known/oauth-authorization-server")
async def oauth_authorization_server() -> JSONResponse:
    return JSONResponse(authorization_server_metadata(), headers=_CACHE_CONTROL)


@router.get("/.well-known/jwks.json")
async def jwks() -> JSONResponse:
    return JSONResponse(get_jwt_service().jwks(), headers=_CACHE_CONTROL)
