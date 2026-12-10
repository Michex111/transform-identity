"""Composition root.

This is the only module that knows which adapter implements each port and how
application services are assembled. The API layer asks FastAPI dependencies for
these objects rather than importing adapters directly, so a different transport
(or a test double) can be supplied without touching the endpoints.
"""

from __future__ import annotations

from functools import lru_cache

from transform_identity.adapters.avatar_pillow import PillowImageTranscoder
from transform_identity.adapters.rate_limit import InMemoryRateLimiter
from transform_identity.adapters.transform_http import TransformResourcePolicy
from transform_identity.ports import (
    ImageTranscoderPort,
    RateLimiterPort,
    ResourcePolicyPort,
)
from transform_identity.services.avatars import AvatarService
from transform_identity.services.client_auth import OAuthClientAuthenticator
from transform_identity.services.client_registration import ClientRegistrationService
from transform_identity.services.connected_apps import ConnectedAppService
from transform_identity.services.consent import ConsentService

#: Public registration is idempotent-ish and cheap, but a burst of thousands of
#: rows is not. In-process is a deliberate first step; a shared limiter can be
#: substituted behind ``RateLimiterPort``.
_REGISTER_WINDOW_SECONDS = 60.0
_REGISTER_LIMIT = 20


@lru_cache
def get_resource_policy() -> ResourcePolicyPort:
    return TransformResourcePolicy.from_settings()


@lru_cache
def get_avatar_transcoder() -> ImageTranscoderPort:
    return PillowImageTranscoder()


@lru_cache
def get_registration_rate_limiter() -> RateLimiterPort:
    return InMemoryRateLimiter(limit=_REGISTER_LIMIT, window_seconds=_REGISTER_WINDOW_SECONDS)


@lru_cache
def get_connected_app_service() -> ConnectedAppService:
    return ConnectedAppService(get_resource_policy())


@lru_cache
def get_consent_service() -> ConsentService:
    return ConsentService(get_resource_policy())


@lru_cache
def get_avatar_service() -> AvatarService:
    return AvatarService(get_avatar_transcoder())


@lru_cache
def get_oauth_client_authenticator() -> OAuthClientAuthenticator:
    return OAuthClientAuthenticator()


@lru_cache
def get_client_registration_service() -> ClientRegistrationService:
    return ClientRegistrationService(get_registration_rate_limiter())


def reset_container_caches() -> None:
    """Rebuild adapters from current settings (tests and long-lived reloads)."""
    get_resource_policy.cache_clear()
    get_avatar_transcoder.cache_clear()
    get_registration_rate_limiter.cache_clear()
    get_connected_app_service.cache_clear()
    get_consent_service.cache_clear()
    get_avatar_service.cache_clear()
    get_oauth_client_authenticator.cache_clear()
    get_client_registration_service.cache_clear()
