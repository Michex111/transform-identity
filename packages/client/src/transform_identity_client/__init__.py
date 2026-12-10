"""Installable client for the Transform identity service.

Public surface (see ``docs/contracts.md`` section 10): configuration, models,
JWT verification through a cached JWKS, RFC 7662 introspection, and FastAPI
dependencies that also understand gateway-attested API-key headers.

This package intentionally never imports the ``transform_identity`` service.
"""

from __future__ import annotations

from .config import IdentityConfig
from .errors import InvalidTokenError
from .fastapi import current_principal, current_user
from .gateway import gateway_principal
from .introspection import IntrospectionClient
from .jwks import JWKSCache
from .models import IntrospectionResult, Principal
from .scopes import normalize_scopes
from .verifier import TokenVerifier

__version__ = "0.1.0"

__all__ = [
    "IdentityConfig",
    "IntrospectionClient",
    "IntrospectionResult",
    "InvalidTokenError",
    "JWKSCache",
    "Principal",
    "TokenVerifier",
    "current_principal",
    "current_user",
    "gateway_principal",
    "normalize_scopes",
]
