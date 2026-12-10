"""Shared OAuth scope vocabulary for Transform services.

The catalog is deliberately explicit: downstream services, the identity
service, and the consent screens all import the same names instead of spelling
scope strings. Unknown scopes are preserved by :func:`normalize_scopes` so a
grant issued by a newer identity service stays visible, but authorization
checks are membership-based and therefore never widen access implicitly.
"""

from __future__ import annotations

from collections.abc import Iterable

OPENID = "openid"
PROFILE = "profile"
EMAIL = "email"
OFFLINE_ACCESS = "offline_access"

#: Full access to the Transform API, granted to first-party clients.
API_FULL = "api:full"

DOCUMENTS_READ = "documents.read"
DOCUMENTS_CONVERT = "documents.convert"
DOCUMENTS_WRITE = "documents.write"
DOCUMENTS_DELETE = "documents.delete"
WORKSPACES_READ = "workspaces.read"
WORKSPACES_EXECUTE = "workspaces.execute"

#: Standard OIDC scopes. ``offline_access`` is a request marker, not a
#: capability, but it appears on tokens and headers so it is normalized.
OIDC_SCOPES: tuple[str, ...] = (OPENID, PROFILE, EMAIL, OFFLINE_ACCESS)

#: Scopes an MCP agent may hold over a user's documents and workspaces.
MCP_SCOPES: tuple[str, ...] = (
    DOCUMENTS_READ,
    DOCUMENTS_CONVERT,
    DOCUMENTS_WRITE,
    DOCUMENTS_DELETE,
    WORKSPACES_READ,
    WORKSPACES_EXECUTE,
)

#: Every scope this client knows, in canonical display order.
ALL_SCOPES: tuple[str, ...] = (OPENID, PROFILE, EMAIL, OFFLINE_ACCESS, API_FULL, *MCP_SCOPES)

KNOWN_SCOPES: frozenset[str] = frozenset(ALL_SCOPES)

_SCOPE_ORDER: dict[str, int] = {scope: index for index, scope in enumerate(ALL_SCOPES)}


def normalize_scopes(raw: str | Iterable[str] | None) -> tuple[str, ...]:
    """Split, de-duplicate and order scope strings deterministically.

    Space-delimited strings (the OAuth wire form) and iterables are both
    accepted. Catalog scopes come first in :data:`ALL_SCOPES` order; scopes this
    version does not know follow in sorted order so they are never dropped
    silently. Empty values are discarded.
    """
    if raw is None:
        return ()
    if isinstance(raw, str):
        candidates = raw.replace(",", " ").split()
    else:
        candidates = [value for value in raw if isinstance(value, str)]

    seen: dict[str, None] = {}
    for value in candidates:
        scope = value.strip()
        if scope:
            seen.setdefault(scope, None)

    known = sorted((scope for scope in seen if scope in _SCOPE_ORDER), key=_SCOPE_ORDER.__getitem__)
    unknown = sorted(scope for scope in seen if scope not in _SCOPE_ORDER)
    return (*known, *unknown)


def scopes_from_claim(claim: str | Iterable[str] | None) -> frozenset[str]:
    """Normalize the ``scope`` claim (or header) into a frozenset."""
    return frozenset(normalize_scopes(claim))


def scope_string(scopes: Iterable[str]) -> str:
    """Render scopes as a space-delimited ``scope`` value."""
    return " ".join(normalize_scopes(scopes))
