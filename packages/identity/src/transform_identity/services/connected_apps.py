"""Connected-app use cases: list, edit, pause, resume, revoke OAuth grants.

A grant is split across two owners: identity holds consent and scopes; transform
holds the folder/history binding, keyed by the same ``grant_id``. The service
joins the two behind :class:`ResourcePolicyPort`, so the HTTP endpoint only
translates a request and a response.

An unavailable transform degrades to the fail-closed defaults rather than
hiding the grant.
"""

from __future__ import annotations

import asyncio

from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.models import OAuthGrantModel
from transform_identity.ports import ResourcePolicyPort
from transform_identity.schemas.connected_apps import (
    ConnectedAppListResponse,
    ConnectedAppResponse,
    UpdateConnectedAppRequest,
)
from transform_identity.security.exceptions import InvalidGrantError
from transform_identity.services import grants, oauth_clients
from transform_identity.services.errors import (
    ConnectedAppNotFoundError,
    InvalidFolderScopeError,
    InvalidGrantStateError,
    InvalidScopeError,
    UnknownClientError,
)
from transform_identity.services.oauth_clients import normalize_scopes_for_client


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


class ConnectedAppService:
    def __init__(self, resource_policy: ResourcePolicyPort) -> None:
        self._resource_policy = resource_policy

    async def _bindings(self, grant_ids: list[str]) -> dict[str, dict | None]:
        results = await asyncio.gather(
            *(
                self._resource_policy.get_grant_folder_scope(grant_id)
                for grant_id in grant_ids
            ),
            return_exceptions=True,
        )
        return {
            grant_id: (result if isinstance(result, dict) else None)
            for grant_id, result in zip(grant_ids, results, strict=True)
        }

    async def list_for_user(
        self, db: AsyncSession, user_id: int
    ) -> ConnectedAppListResponse:
        rows = await grants.list_for_user(db, user_id)
        bindings = await self._bindings([row.id for row in rows])
        return ConnectedAppListResponse(
            apps=[_to_response(row, bindings.get(row.id)) for row in rows]
        )

    async def update(
        self,
        db: AsyncSession,
        *,
        user_id: int,
        grant_id: str,
        payload: UpdateConnectedAppRequest,
    ) -> ConnectedAppResponse:
        grant = await grants.get_grant_for_user(db, grant_id, user_id)
        if grant is None:
            raise ConnectedAppNotFoundError("Connected app not found.")

        if payload.status is not None:
            grant = await self._apply_status(db, grant, payload.status)

        if payload.scopes is not None and grant.status != grants.STATUS_REVOKED:
            await self._apply_scopes(db, grant, payload.scopes)

        if grant.status != grants.STATUS_REVOKED and (
            payload.folder_access is not None
            or payload.folder_id is not None
            or payload.history_scope is not None
        ):
            await self._apply_folder_binding(
                grant=grant, user_id=user_id, payload=payload
            )

        await db.commit()
        binding = await self._resource_policy.get_grant_folder_scope(grant.id)
        return _to_response(grant, binding)

    async def revoke(self, db: AsyncSession, *, user_id: int, grant_id: str) -> None:
        grant = await grants.get_grant_for_user(db, grant_id, user_id)
        if grant is None:
            raise ConnectedAppNotFoundError("Connected app not found.")
        await grants.revoke_grant(db, grant)
        await db.commit()
        await self._resource_policy.delete_grant_folder_scope(grant.id)

    async def _apply_scopes(
        self, db: AsyncSession, grant: OAuthGrantModel, requested_scopes: list[str]
    ) -> None:
        client = await oauth_clients.get_client(db, grant.client_id)
        if client is None:
            raise UnknownClientError("This application is no longer registered.")
        approved = set(normalize_scopes_for_client(client, requested_scopes))
        # Narrowing is always safe; asking for more goes through a fresh consent.
        narrowed = [value for value in grants.scopes_of(grant) if value in approved]
        if not narrowed:
            raise InvalidScopeError("A connected app must keep at least one permission.")
        grant.scopes = " ".join(narrowed)
        await db.flush()

    async def _apply_folder_binding(
        self,
        *,
        grant: OAuthGrantModel,
        user_id: int,
        payload: UpdateConnectedAppRequest,
    ) -> None:
        """Persist the resource-level half, leaving omitted fields unchanged."""
        current = await self._resource_policy.get_grant_folder_scope(grant.id) or {}
        folder_access = payload.folder_access or str(current.get("folder_access") or "ALL")
        folder_id = (
            payload.folder_id if payload.folder_id is not None else current.get("folder_id")
        )
        history_scope = payload.history_scope or str(current.get("history_scope") or "AGENT")
        if folder_access == "FOLDER" and not folder_id:
            raise InvalidFolderScopeError(
                "Choose a folder when restricting access to one folder."
            )
        await self._resource_policy.set_grant_folder_scope(
            grant_id=grant.id,
            user_id=user_id,
            folder_access=folder_access,
            folder_id=folder_id if folder_access == "FOLDER" else None,
            history_scope=history_scope,
        )

    async def _apply_status(
        self, db: AsyncSession, grant: OAuthGrantModel, target: str
    ) -> OAuthGrantModel:
        try:
            if target == "ACTIVE":
                return await grants.resume_grant(db, grant)
            if target == "PAUSED":
                return await grants.pause_grant(db, grant)
            grant = await grants.revoke_grant(db, grant)
            await self._resource_policy.delete_grant_folder_scope(grant.id)
            return grant
        except InvalidGrantError as exc:
            raise InvalidGrantStateError(str(exc)) from None
