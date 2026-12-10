"""Configuration for the identity client.

The library is side-effect free: the configuration only describes endpoints and
tolerance windows. It performs no discovery, no network I/O, and no environment
reads. Production callers are responsible for using HTTPS endpoints.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, field_validator

JWKS_PATH = "/.well-known/jwks.json"
INTROSPECTION_PATH = "/oauth/introspect"


def _join_url(base: str, path: str) -> str:
    return base.rstrip("/") + path


def _validate_absolute_url(value: str) -> str:
    stripped = value.strip()
    parts = urlsplit(stripped)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ValueError("must be an absolute http(s) URL")
    return stripped


class IdentityConfig(BaseModel):
    """Endpoints and tolerance settings shared by verifiers and clients."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    issuer: str
    audiences: tuple[str, ...] = ("transform-api",)
    jwks_url: str | None = None
    jwks_cache_ttl_seconds: int = 300
    jwks_min_refresh_seconds: int = 30
    clock_skew_seconds: int = 30
    http_timeout_seconds: float = 5.0
    introspection_url: str | None = None

    @field_validator("issuer")
    @classmethod
    def _validate_issuer(cls, value: str) -> str:
        return _validate_absolute_url(value)

    @field_validator("audiences", mode="before")
    @classmethod
    def _coerce_audiences(cls, value: Any) -> Any:
        if value is None:
            return ()
        if isinstance(value, str):
            parts: Iterable[str] = value.replace(",", " ").split()
        else:
            parts = (str(part) for part in value)
        return tuple(dict.fromkeys(part.strip() for part in parts if part.strip()))

    @field_validator("jwks_url", "introspection_url")
    @classmethod
    def _validate_optional_url(cls, value: str | None) -> str | None:
        return None if value is None else _validate_absolute_url(value)

    @field_validator("jwks_cache_ttl_seconds", "jwks_min_refresh_seconds", "clock_skew_seconds")
    @classmethod
    def _non_negative(cls, value: int) -> int:
        if value < 0:
            raise ValueError("must not be negative")
        return value

    @field_validator("http_timeout_seconds")
    @classmethod
    def _positive_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("must be positive")
        return value

    def model_post_init(self, __context: object) -> None:
        if self.jwks_url is None:
            object.__setattr__(self, "jwks_url", _join_url(self.issuer, JWKS_PATH))
        if self.introspection_url is None:
            object.__setattr__(
                self, "introspection_url", _join_url(self.issuer, INTROSPECTION_PATH)
            )

    @property
    def resolved_jwks_url(self) -> str:
        """JWKS endpoint, defaulting to the issuer's well-known path."""
        return self.jwks_url or _join_url(self.issuer, JWKS_PATH)

    @property
    def resolved_introspection_url(self) -> str:
        """Introspection endpoint, defaulting to the issuer's OAuth path."""
        return self.introspection_url or _join_url(self.issuer, INTROSPECTION_PATH)
