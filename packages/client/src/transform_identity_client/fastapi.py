"""FastAPI dependencies backed by process-wide configuration.

Applications call :func:`configure` once at startup. The dependency factories
then build (or return) the shared verifier and introspection client. All
FastAPI imports stay in this module so the rest of the package is framework
agnostic.
"""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request, status

from .config import IdentityConfig
from .errors import InvalidTokenError
from .gateway import gateway_principal as _gateway_principal
from .introspection import IntrospectionClient
from .models import Principal
from .verifier import TokenVerifier

_config: IdentityConfig | None = None
_verifier: TokenVerifier | None = None
_introspection_client: IntrospectionClient | None = None
_gateway_secret: str | None = None


def configure(
    *,
    config: IdentityConfig | None = None,
    verifier: TokenVerifier | None = None,
    introspection_client: IntrospectionClient | None = None,
    gateway_shared_secret: str | None = None,
    introspection_client_id: str | None = None,
    introspection_client_secret: str | None = None,
) -> None:
    """Install process-wide dependencies used by the FastAPI helpers.

    Providing ``config`` is enough for JWT verification; an introspection client
    is only built when both ``introspection_client_id`` and
    ``introspection_client_secret`` are supplied (or an instance is passed
    explicitly).
    """
    global _config, _verifier, _introspection_client, _gateway_secret

    _config = config
    _verifier = verifier
    _gateway_secret = gateway_shared_secret

    if introspection_client is not None:
        _introspection_client = introspection_client
    elif config is not None and introspection_client_id and introspection_client_secret is not None:
        _introspection_client = IntrospectionClient(
            config, introspection_client_id, introspection_client_secret
        )
    else:
        _introspection_client = None

    if _verifier is None and config is not None:
        _verifier = TokenVerifier(config)


def reset_configuration() -> None:
    """Clear configured dependencies (primarily for tests)."""
    global _config, _verifier, _introspection_client, _gateway_secret
    _config = None
    _verifier = None
    _introspection_client = None
    _gateway_secret = None


def get_config() -> IdentityConfig:
    """Return the configured :class:`IdentityConfig`."""
    if _config is None:
        raise RuntimeError(
            "transform_identity_client is not configured; call "
            "transform_identity_client.fastapi.configure(config=...)"
        )
    return _config


def get_verifier() -> TokenVerifier:
    """FastAPI dependency returning the shared :class:`TokenVerifier`."""
    global _verifier
    if _verifier is not None:
        return _verifier
    if _config is None:
        raise RuntimeError(
            "transform_identity_client is not configured; call "
            "transform_identity_client.fastapi.configure(config=...)"
        )
    _verifier = TokenVerifier(_config)
    return _verifier


def get_introspection_client() -> IntrospectionClient:
    """FastAPI dependency returning the shared :class:`IntrospectionClient`."""
    if _introspection_client is None:
        raise RuntimeError(
            "no introspection client is configured; call "
            "transform_identity_client.fastapi.configure("
            "introspection_client_id=..., introspection_client_secret=...)"
        )
    return _introspection_client


def get_gateway_shared_secret() -> str | None:
    """FastAPI dependency returning the configured gateway shared secret."""
    return _gateway_secret


async def current_principal(
    request: Request,
    verifier: TokenVerifier = Depends(get_verifier),
) -> Principal:
    """Resolve the caller from gateway attestation or a bearer token.

    Gateway headers win only when they verify against the shared secret. Any
    header that looks like a gateway assertion but fails verification is a 401;
    it never falls through to the bearer token.
    """
    try:
        attested = _gateway_principal(request, _gateway_secret)
    except InvalidTokenError as exc:
        raise _unauthorized(str(exc)) from exc
    if attested is not None:
        return attested

    scheme, _, credentials = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not credentials.strip():
        raise _unauthorized("missing bearer token")

    try:
        return await verifier.verify(credentials.strip())
    except InvalidTokenError as exc:
        raise _unauthorized(str(exc)) from exc


#: Backwards-compatible alias used by older routers; it is the same dependency
#: and the returned object always exposes ``.id``.
current_user = current_principal


def _unauthorized(message: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={"code": "invalid_token", "message": message},
        headers={"WWW-Authenticate": "Bearer"},
    )


__all__ = [
    "configure",
    "current_principal",
    "current_user",
    "get_config",
    "get_gateway_shared_secret",
    "get_introspection_client",
    "get_verifier",
    "reset_configuration",
]
