"""Standing OAuth consent: the grant row.

A grant is a user's durable approval for one client.  Resource-level policy (for example
which folder an MCP agent may touch) deliberately lives in the resource service and is keyed
by ``grant_id``; this module only owns the subject-level scope set and the lifecycle.

Lifecycle::

    ACTIVE --pause--> PAUSED --resume--> ACTIVE
       |                 |
       +----revoke-------+---> REVOKED (terminal)

Revocation is terminal: :func:`resume_grant` refuses a revoked grant, and only a fresh
explicit authorization (:func:`get_or_create_grant` via re-consent) can create a new active
state.  Revoking also kills every opaque token already issued for the grant so nothing that
was minted before the decision can be revived.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.models import (
    OAuthClientModel,
    OAuthGrantModel,
    OAuthTokenModel,
    UserModel,
)
from transform_identity.security.exceptions import InvalidGrantError
from transform_identity.services.oauth_clients import normalize_scopes_for_client

STATUS_ACTIVE = "ACTIVE"
STATUS_PAUSED = "PAUSED"
STATUS_REVOKED = "REVOKED"


def _now() -> datetime:
    return datetime.now(UTC)


def _scope_string(scopes: Iterable[str]) -> str:
    return " ".join(value for value in scopes if value)


def scopes_of(grant: OAuthGrantModel) -> list[str]:
    return [value for value in (grant.scopes or "").split() if value]


async def list_for_user(db: AsyncSession, user_id: int) -> list[OAuthGrantModel]:
    """All grants for a user, newest consent first (Connected apps screen)."""
    result = await db.execute(
        select(OAuthGrantModel)
        .where(OAuthGrantModel.user_id == user_id)
        .order_by(OAuthGrantModel.created_at.desc())
    )
    return list(result.scalars().all())


async def get_grant_for_user(
    db: AsyncSession, grant_id: str, user_id: int
) -> OAuthGrantModel | None:
    """A grant scoped to its owner; a foreign/guesed id is indistinguishable from missing."""
    grant = await get_grant(db, grant_id)
    if grant is None or int(grant.user_id) != user_id:
        return None
    return grant


async def get_grant(db: AsyncSession, grant_id: str) -> OAuthGrantModel | None:
    if not grant_id:
        return None
    return await db.get(OAuthGrantModel, grant_id)


async def get_grant_for_user_client(
    db: AsyncSession, *, user_id: int, client_id: str
) -> OAuthGrantModel | None:
    result = await db.execute(
        select(OAuthGrantModel).where(
            OAuthGrantModel.user_id == user_id,
            OAuthGrantModel.client_id == client_id,
        )
    )
    return result.scalar_one_or_none()


async def get_or_create_grant(
    db: AsyncSession,
    *,
    user: UserModel,
    client: OAuthClientModel,
    scopes: list[str],
    resource: str | None,
) -> OAuthGrantModel:
    """Record (or refresh) a user's explicit consent.

    This must only be called after the user approved ``scopes`` on the consent screen; the
    caller passes exactly what the user saw.  Values the client never registered are dropped
    by :func:`normalize_scopes_for_client`, so an unknown scope in the request can never be
    persisted as silently-widened access.

    An existing paused grant is reactivated by an explicit re-consent.  A revoked grant is
    terminal for the *old* grant, but an explicit new authorization legitimately re-enables
    the row (there can only be one per user/client thanks to the unique constraint).
    """
    cleaned = normalize_scopes_for_client(client, scopes)
    if not cleaned:
        raise InvalidGrantError("The authorization request grants no scopes.")

    now = _now()
    grant = await get_grant_for_user_client(
        db, user_id=user.id, client_id=client.client_id
    )
    if grant is None:
        grant = OAuthGrantModel(
            id=uuid.uuid4().hex,
            user_id=user.id,
            client_id=client.client_id,
            client_name=client.client_name,
            scopes=_scope_string(cleaned),
            status=STATUS_ACTIVE,
            resource=resource,
            created_at=now,
            updated_at=now,
        )
        db.add(grant)
        await db.flush()
        return grant

    grant.client_name = client.client_name
    grant.scopes = _scope_string(cleaned)
    if resource is not None:
        grant.resource = resource
    grant.status = STATUS_ACTIVE
    grant.paused_at = None
    grant.revoked_at = None
    grant.updated_at = now
    await db.flush()
    return grant


async def is_grant_active(grant: OAuthGrantModel | None) -> bool:
    """True only for a grant in ``ACTIVE`` state.

    ``PAUSED`` deliberately reports false: a paused connection must stop working on the
    next request rather than at token expiry.
    """
    return grant is not None and grant.status == STATUS_ACTIVE


async def pause_grant(db: AsyncSession, grant: OAuthGrantModel) -> OAuthGrantModel:
    if grant.status == STATUS_REVOKED:
        raise InvalidGrantError("A revoked grant cannot be paused.")
    if grant.status != STATUS_PAUSED:
        now = _now()
        grant.status = STATUS_PAUSED
        grant.paused_at = now
        grant.updated_at = now
        await db.flush()
    return grant


async def resume_grant(db: AsyncSession, grant: OAuthGrantModel) -> OAuthGrantModel:
    if grant.status == STATUS_REVOKED:
        raise InvalidGrantError(
            "A revoked grant is terminal; re-authorize the client instead."
        )
    if grant.status == STATUS_PAUSED:
        now = _now()
        grant.status = STATUS_ACTIVE
        grant.paused_at = None
        grant.updated_at = now
        await db.flush()
    return grant


async def revoke_grant(db: AsyncSession, grant: OAuthGrantModel) -> OAuthGrantModel:
    """Terminally revoke a grant and every opaque token issued for it."""
    if grant.status != STATUS_REVOKED:
        now = _now()
        grant.status = STATUS_REVOKED
        grant.revoked_at = now
        grant.paused_at = None
        grant.updated_at = now
        await revoke_tokens_for_grant(db, grant.id)
        await db.flush()
    return grant


async def revoke_tokens_for_grant(db: AsyncSession, grant_id: str) -> None:
    result = await db.execute(
        select(OAuthTokenModel).where(
            OAuthTokenModel.grant_id == grant_id,
            OAuthTokenModel.revoked_at.is_(None),
        )
    )
    now = _now()
    for token in result.scalars():
        token.revoked_at = now
    await db.flush()


async def touch_grant(db: AsyncSession, grant: OAuthGrantModel) -> None:
    grant.last_used_at = _now()
    await db.flush()
