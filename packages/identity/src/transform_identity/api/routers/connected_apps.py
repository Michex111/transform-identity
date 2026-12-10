"""Connected-app management: list, edit, pause, resume, revoke OAuth grants.

A grant is split across two owners: identity holds consent and scopes; transform
holds the folder/history binding, keyed by the same ``grant_id``. The list and
edit endpoints join the two so the settings screen sees one object, and an
unavailable transform degrades to the fail-closed defaults rather than hiding
the grant.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, status

from transform_identity.api.deps import CurrentUser, DBSession
from transform_identity.api.errors import api_error
from transform_identity.models import OAuthGrantModel
from transform_identity.schemas.connected_apps import (
    ConnectedAppListResponse,
    ConnectedAppResponse,
    UpdateConnectedAppRequest,
)
from transform_identity.security.exceptions import InvalidGrantError
from transform_identity.services import grants, oauth_clients, transform_client
from transform_identity.services.oauth_clients import normalize_scopes_for_client

oauth_router = APIRouter(prefix="/api/v1/oauth", tags=["connected-apps"])
compat_router = APIRouter(prefix="/api/v1/mcp", tags=["connected-apps"])


def _to_response(
    grant: OAuthGrantModel, binding: dict | None = None
) -> ConnectedAppResponse:
    binding = binding or {}
    folder_access = str(binding.get("folder_access") or "ALL")
    folder_id = binding.get("folder_id")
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
        folder_access=folder_access,
        folder_id=folder_id,
        folder_name=None,
        history_scope=str(binding.get("history_scope") or "AGENT"),
    )


async def _bindings(grant_ids: list[str]) -> dict[str, dict | None]:
    results = await asyncio.gather(
        *(transform_client.get_grant_folder_scope(grant_id) for grant_id in grant_ids),
        return_exceptions=True,
    )
    return {
        grant_id: (result if isinstance(result, dict) else None)
        for grant_id, result in zip(grant_ids, results, strict=True)
    }


async def _list(db, user) -> ConnectedAppListResponse:
    rows = await grants.list_for_user(db, user.id)
    bindings = await _bindings([row.id for row in rows])
    return ConnectedAppListResponse(
        apps=[_to_response(row, bindings.get(row.id)) for row in rows]
    )


async def _apply_folder_binding(
    *, grant: OAuthGrantModel, user_id: int, payload: UpdateConnectedAppRequest
) -> None:
    """Persist the resource-level half, leaving omitted fields unchanged."""
    current = await transform_client.get_grant_folder_scope(grant.id) or {}
    folder_access = payload.folder_access or str(current.get("folder_access") or "ALL")
    folder_id = (
        payload.folder_id
        if payload.folder_id is not None
        else current.get("folder_id")
    )
    history_scope = payload.history_scope or str(current.get("history_scope") or "AGENT")
    if folder_access == "FOLDER" and not folder_id:
        raise api_error(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "INVALID_FOLDER_SCOPE",
            "Choose a folder when restricting access to one folder.",
        )
    await transform_client.set_grant_folder_scope(
        grant_id=grant.id,
        user_id=user_id,
        folder_access=folder_access,
        folder_id=folder_id if folder_access == "FOLDER" else None,
        history_scope=history_scope,
    )


async def _apply_status(db, grant: OAuthGrantModel, target: str) -> OAuthGrantModel:
    try:
        if target == "ACTIVE":
            return await grants.resume_grant(db, grant)
        if target == "PAUSED":
            return await grants.pause_grant(db, grant)
        grant = await grants.revoke_grant(db, grant)
        await transform_client.delete_grant_folder_scope(grant.id)
        return grant
    except InvalidGrantError as exc:
        raise api_error(status.HTTP_409_CONFLICT, "INVALID_STATE", str(exc)) from None


async def _update(
    db, user, grant_id: str, payload: UpdateConnectedAppRequest
) -> ConnectedAppResponse:
    grant = await grants.get_grant_for_user(db, grant_id, user.id)
    if grant is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "NOT_FOUND", "Connected app not found.")

    if payload.status is not None:
        grant = await _apply_status(db, grant, payload.status)

    if payload.scopes is not None and grant.status != "REVOKED":
        client = await oauth_clients.get_client(db, grant.client_id)
        if client is None:
            raise api_error(
                status.HTTP_409_CONFLICT,
                "INVALID_CLIENT",
                "This application is no longer registered.",
            )
        approved = set(normalize_scopes_for_client(client, payload.scopes))
        # Narrowing is always safe; asking for more goes through a fresh consent.
        narrowed = [value for value in grants.scopes_of(grant) if value in approved]
        if not narrowed:
            raise api_error(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "INVALID_SCOPE",
                "A connected app must keep at least one permission.",
            )
        grant.scopes = " ".join(narrowed)
        await db.flush()

    if grant.status != "REVOKED" and (
        payload.folder_access is not None
        or payload.folder_id is not None
        or payload.history_scope is not None
    ):
        await _apply_folder_binding(grant=grant, user_id=user.id, payload=payload)

    await db.commit()
    binding = await transform_client.get_grant_folder_scope(grant.id)
    return _to_response(grant, binding)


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
