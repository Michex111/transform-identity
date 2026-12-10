"""Public data models returned by the identity client."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from .scopes import normalize_scopes

AuthMethod = Literal["jwt", "api_key"]


@dataclass(frozen=True, slots=True)
class Principal:
    """The authenticated caller behind a request.

    ``id`` is always the identity service's user id (the ``sub`` claim or the
    gateway-attested subject), never a profile value. Profile claims are
    convenience data and must not be used for authorization decisions.
    """

    id: int
    username: str | None = None
    email: str | None = None
    email_verified: bool = False
    scopes: frozenset[str] = frozenset()
    client_id: str | None = None
    method: AuthMethod = "jwt"
    raw_claims: dict[str, Any] = field(default_factory=dict)

    def has_scope(self, scope: str) -> bool:
        """Whether the principal holds ``scope``."""
        return scope in self.scopes

    def has_scopes(self, *scopes: str) -> bool:
        """Whether the principal holds every scope in ``scopes``."""
        return all(scope in self.scopes for scope in scopes)


@dataclass(frozen=True, slots=True)
class IntrospectionResult:
    """RFC 7662 introspection result for an API key or token."""

    active: bool
    subject: str | None = None
    user_id: int | None = None
    key_id: str | None = None
    scopes: frozenset[str] = frozenset()
    rate_limit_per_minute: int | None = None
    expires_at: int | None = None

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> IntrospectionResult:
        """Build a result from a raw introspection response.

        ``active`` must be a real boolean; a missing or non-boolean value is
        treated as inactive rather than guessed at.
        """
        active = payload.get("active") is True
        subject = _as_str(payload.get("sub"))
        scopes_raw = payload.get("scope", payload.get("scopes"))
        scopes = frozenset(normalize_scopes(_scope_input(scopes_raw)))
        user_id = _as_int(payload.get("user_id"))
        if user_id is None:
            user_id = _as_int(subject)
        return cls(
            active=active,
            subject=subject,
            user_id=user_id,
            key_id=_as_str(payload.get("key_id")),
            scopes=scopes,
            rate_limit_per_minute=_as_int(payload.get("rate_limit_per_minute")),
            expires_at=_as_int(payload.get("exp", payload.get("expires_at"))),
        )


def _scope_input(value: Any) -> str | list[str] | None:
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple, set, frozenset)):
        return [item for item in value if isinstance(item, str)]
    return None


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_str(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, int):
        return str(value)
    return None
