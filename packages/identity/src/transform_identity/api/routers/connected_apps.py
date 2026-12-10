"""Connected-app management: list, pause, resume, revoke OAuth grants."""

from __future__ import annotations

from fastapi import APIRouter, status

from transform_identity.api.deps import CurrentUser, DBSession
from transform_identity.api.errors import api_error
from transform_identity.schemas.connected_apps import (
    ConnectedAppListResponse,
    ConnectedAppResponse,
    UpdateConnectedAppRequest,
)
from transform_identity.security.exceptions import InvalidGrantError
from transform_identity.services import grants, transform_client

oauth_router = APIRouter(prefix="/api/v1/oauth", tags=["connected-apps"])
compat_router = APIRouter(prefix="/api/v1/mcp", tags=["connected-apps"])


def _to_response(grant) -> ConnectedAppResponse:
    return ConnectedAppResponse(
        id=grant.id,
        client_id=grant.client_id,
        client_name=grant.client_name,
        scopes=grants.scopes_of(grant),
        status=grant.status,
        resource=grant.resource,
        created_at=grant.created_at,
        last_used_at=grant.last_used_at,
        paused_at=grant.paused_at,
        revoked_at=grant.revoked_at,
    )


async def _list(db, user) -> ConnectedAppListResponse:
    rows = await grants.list_for_user(db, user.id)
    return ConnectedAppListResponse(apps=[_to_response(row) for row in rows])


async def _update(
    db, user, grant_id: str, payload: UpdateConnectedAppRequest
) -> ConnectedAppResponse:
    grant = await grants.get_grant_for_user(db, grant_id, user.id)
    if grant is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "NOT_FOUND", "Connected app not found.")
    try:
        if payload.status == "ACTIVE":
            grant = await grants.resume_grant(db, grant)
        elif payload.status == "PAUSED":
            grant = await grants.pause_grant(db, grant)
        else:
            grant = await grants.revoke_grant(db, grant)
            await transform_client.delete_grant_folder_scope(grant.id)
    except InvalidGrantError as exc:
        raise api_error(status.HTTP_409_CONFLICT, "INVALID_STATE", str(exc)) from None
    await db.commit()
    return _to_response(grant)


async def _revoke(db, user, grant_id: str) -> None:
    grant = await grants.get_grant_for_user(db, grant_id, user.id)
    if grant is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "NOT_FOUND", "Connected app not found.")
    await grants.revoke_grant(db, grant)
    await db.commit()
    await transform_client.delete_grant_folder_scope(grant.id)


@oauth_router.get("/connected-apps", response_model=ConnectedAppListResponse)
async def list_connected_apps(current_user: CurrentUser, db: DBSession) -> ConnectedAppListResponse:
    return await _list(db, current_user)


@oauth_router.patch("/connected-apps/{grant_id}", response_model=ConnectedAppResponse)
async def update_connected_app(
    grant_id: str,
    payload: UpdateConnectedAppRequest,
    current_user: CurrentUser,
    db: DBSession,
) -> ConnectedAppResponse:
    return await _update(db, current_user, grant_id, payload)


@oauth_router.delete("/connected-apps/{grant_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_connected_app(grant_id: str, current_user: CurrentUser, db: DBSession) -> None:
    await _revoke(db, current_user, grant_id)


# Compatibility aliases for the SPA path that used to live on transform-api.
@compat_router.get("/connected-apps", response_model=ConnectedAppListResponse)
async def compat_list_connected_apps(
    current_user: CurrentUser, db: DBSession
) -> ConnectedAppListResponse:
    return await _list(db, current_user)


@compat_router.patch("/connected-apps/{grant_id}", response_model=ConnectedAppResponse)
async def compat_update_connected_app(
    grant_id: str,
    payload: UpdateConnectedAppRequest,
    current_user: CurrentUser,
    db: DBSession,
) -> ConnectedAppResponse:
    return await _update(db, current_user, grant_id, payload)


@compat_router.delete("/connected-apps/{grant_id}", status_code=status.HTTP_204_NO_CONTENT)
async def compat_delete_connected_app(
    grant_id: str, current_user: CurrentUser, db: DBSession
) -> None:
    await _revoke(db, current_user, grant_id)
