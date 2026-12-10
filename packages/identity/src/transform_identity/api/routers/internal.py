"""Internal, token-protected endpoints used by resource services.

Never routed by the public gateway. The shared secret is compared in constant time.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import func, or_, select

from transform_identity.api.deps import DBSession, require_internal_token
from transform_identity.models.api_key import APIKeyModel
from transform_identity.security.exceptions import InvalidGrantError
from transform_identity.services import grants, transform_client

router = APIRouter(prefix="/internal", tags=["internal"], include_in_schema=False)


@router.get("/users/{user_id}/api-key-count")
async def active_api_key_count(
    user_id: int,
    db: DBSession,
    _: None = Depends(require_internal_token),
) -> dict[str, int]:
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
    return {"active": int(count or 0)}


class GrantStatusRequest(BaseModel):
    user_id: int
    status: str


@router.post("/grants/{grant_id}/status")
async def set_grant_status(
    grant_id: str,
    payload: GrantStatusRequest,
    db: DBSession,
    _: None = Depends(require_internal_token),
) -> dict[str, str]:
    """Pause/resume/revoke a grant on behalf of a resource service."""
    grant = await grants.get_grant_for_user(db, grant_id, payload.user_id)
    if grant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Grant not found")
    try:
        if payload.status == "ACTIVE":
            grant = await grants.resume_grant(db, grant)
        elif payload.status == "PAUSED":
            grant = await grants.pause_grant(db, grant)
        elif payload.status == "REVOKED":
            grant = await grants.revoke_grant(db, grant)
            await transform_client.delete_grant_folder_scope(grant.id)
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid status"
            )
    except InvalidGrantError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    await db.commit()
    return {"id": grant.id, "status": grant.status}
