"""Use cases for the token-protected internal API.

The endpoints stay transport-only: these functions own the query and the
grant lifecycle rules, and raise typed errors the router maps.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.models.api_key import APIKeyModel
from transform_identity.models.oauth import OAuthGrantModel
from transform_identity.ports import ResourcePolicyPort
from transform_identity.security.exceptions import InvalidGrantError
from transform_identity.services import grants
from transform_identity.services.errors import (
    GrantNotFoundError,
    InvalidGrantStateError,
    InvalidGrantStatusError,
)


async def count_active_api_keys(db: AsyncSession, user_id: int) -> int:
    now = datetime.now(UTC)
    count = await db.scalar(
        select(func.count())
        .select_from(APIKeyModel)
        .where(
            APIKeyModel.user_id == user_id,
            APIKeyModel.status == "ACTIVE",
            or_(APIKeyModel.expires_at.is_(None), APIKeyModel.expires_at > now),
        )
    )
    return count or 0


async def set_grant_status(
    db: AsyncSession,
    *,
    grant_id: str,
    user_id: int,
    status: str,
    resource_policy: ResourcePolicyPort,
) -> OAuthGrantModel:
    """Pause/resume/revoke a grant on behalf of a resource service."""
    grant = await grants.get_grant_for_user(db, grant_id, user_id)
    if grant is None:
        raise GrantNotFoundError("Grant not found")
    try:
        if status == "ACTIVE":
            grant = await grants.resume_grant(db, grant)
        elif status == "PAUSED":
            grant = await grants.pause_grant(db, grant)
        elif status == "REVOKED":
            grant = await grants.revoke_grant(db, grant)
            await resource_policy.delete_grant_folder_scope(grant.id)
        else:
            raise InvalidGrantStatusError("Invalid status")
    except InvalidGrantError as exc:
        raise InvalidGrantStateError(str(exc)) from None
    await db.commit()
    return grant
