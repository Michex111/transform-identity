"""Internal, token-protected endpoints used by resource services.

Never routed by the public gateway. The shared secret is compared in constant
time; the use cases live in ``services.internal``.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from transform_identity.api.deps import DBSession, ResourcePolicyDep, require_internal_token
from transform_identity.services import internal as internal_service

router = APIRouter(prefix="/internal", tags=["internal"], include_in_schema=False)


@router.get("/users/{user_id}/api-key-count")
async def active_api_key_count(
    user_id: int,
    db: DBSession,
    _: None = Depends(require_internal_token),
) -> dict[str, int]:
    return {"active": await internal_service.count_active_api_keys(db, user_id)}


class GrantStatusRequest(BaseModel):
    user_id: int
    status: str


@router.post("/grants/{grant_id}/status")
async def set_grant_status(
    grant_id: str,
    payload: GrantStatusRequest,
    db: DBSession,
    resource_policy: ResourcePolicyDep,
    _: None = Depends(require_internal_token),
) -> dict[str, str]:
    """Pause/resume/revoke a grant on behalf of a resource service."""
    grant = await internal_service.set_grant_status(
        db,
        grant_id=grant_id,
        user_id=payload.user_id,
        status=payload.status,
        resource_policy=resource_policy,
    )
    return {"id": grant.id, "status": grant.status}
