"""Connected-app management endpoints.

Transport only: authenticate the caller, call the use case, return the schema.
The identity/transform join lives in ``services.connected_apps``.
"""

from __future__ import annotations

from fastapi import APIRouter, status

from transform_identity.api.deps import ConnectedAppServiceDep, CurrentUser, DBSession
from transform_identity.schemas.connected_apps import (
    ConnectedAppListResponse,
    ConnectedAppResponse,
    UpdateConnectedAppRequest,
)

oauth_router = APIRouter(prefix="/api/v1/oauth", tags=["connected-apps"])
compat_router = APIRouter(prefix="/api/v1/mcp", tags=["connected-apps"])


@oauth_router.get("/connected-apps", response_model=ConnectedAppListResponse)
async def list_connected_apps(
    current_user: CurrentUser,
    db: DBSession,
    service: ConnectedAppServiceDep,
) -> ConnectedAppListResponse:
    return await service.list_for_user(db, current_user.id)


@oauth_router.patch("/connected-apps/{grant_id}", response_model=ConnectedAppResponse)
async def update_connected_app(
    grant_id: str,
    payload: UpdateConnectedAppRequest,
    current_user: CurrentUser,
    db: DBSession,
    service: ConnectedAppServiceDep,
) -> ConnectedAppResponse:
    return await service.update(
        db, user_id=current_user.id, grant_id=grant_id, payload=payload
    )


@oauth_router.delete("/connected-apps/{grant_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_connected_app(
    grant_id: str,
    current_user: CurrentUser,
    db: DBSession,
    service: ConnectedAppServiceDep,
) -> None:
    await service.revoke(db, user_id=current_user.id, grant_id=grant_id)


# Compatibility aliases for the SPA path that used to live on transform-api.
@compat_router.get("/connected-apps", response_model=ConnectedAppListResponse)
async def compat_list_connected_apps(
    current_user: CurrentUser,
    db: DBSession,
    service: ConnectedAppServiceDep,
) -> ConnectedAppListResponse:
    return await service.list_for_user(db, current_user.id)


@compat_router.patch("/connected-apps/{grant_id}", response_model=ConnectedAppResponse)
async def compat_update_connected_app(
    grant_id: str,
    payload: UpdateConnectedAppRequest,
    current_user: CurrentUser,
    db: DBSession,
    service: ConnectedAppServiceDep,
) -> ConnectedAppResponse:
    return await service.update(
        db, user_id=current_user.id, grant_id=grant_id, payload=payload
    )


@compat_router.delete("/connected-apps/{grant_id}", status_code=status.HTTP_204_NO_CONTENT)
async def compat_delete_connected_app(
    grant_id: str,
    current_user: CurrentUser,
    db: DBSession,
    service: ConnectedAppServiceDep,
) -> None:
    await service.revoke(db, user_id=current_user.id, grant_id=grant_id)
