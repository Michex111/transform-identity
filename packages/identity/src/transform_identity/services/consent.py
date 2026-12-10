"""Authorization-request and consent use cases.

Both the hosted HTML consent page and the SPA's JSON consent API render the same
validated request and apply the same decision. Keeping that orchestration here
means the transport only parses input, renders output and shapes errors.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from transform_identity.models import UserModel
from transform_identity.ports import ResourcePolicyPort
from transform_identity.services import grants
from transform_identity.services.errors import (
    InvalidFolderScopeError,
    InvalidFolderSelectionError,
)
from transform_identity.services.oidc import (
    AuthorizationView,
    build_authorization_view,
    complete_authorization,
)


@dataclass(frozen=True)
class AuthorizationRequest:
    client_id: str
    redirect_uri: str
    response_type: str = "code"
    scope: str = ""
    code_challenge: str = ""
    code_challenge_method: str = "S256"
    resource: str | None = None
    state: str | None = None
    nonce: str | None = None


@dataclass(frozen=True)
class FolderSelection:
    """Resource-level half of consent, chosen on the consent screen."""

    folder_access: str = "ALL"
    folder_id: str | None = None
    history_scope: str = "AGENT"
    #: Hosted consent only accepts a folder the user actually owns.
    enforce_ownership: bool = False


@dataclass(frozen=True)
class ConsentContext:
    view: AuthorizationView
    folders: list[dict[str, Any]]


class ConsentService:
    def __init__(self, resource_policy: ResourcePolicyPort) -> None:
        self._resource_policy = resource_policy

    async def build_view(
        self, db: AsyncSession, request: AuthorizationRequest
    ) -> AuthorizationView:
        return await build_authorization_view(
            db,
            client_id=request.client_id,
            redirect_uri=request.redirect_uri,
            response_type=request.response_type,
            scope=request.scope,
            code_challenge=request.code_challenge,
            code_challenge_method=request.code_challenge_method,
            resource=request.resource,
            state=request.state,
            nonce=request.nonce,
        )

    async def describe(
        self, db: AsyncSession, *, user_id: int, request: AuthorizationRequest
    ) -> ConsentContext:
        view = await self.build_view(db, request)
        folders = await self._resource_policy.list_folders(user_id)
        return ConsentContext(view=view, folders=folders)

    async def approve(
        self,
        db: AsyncSession,
        *,
        user: UserModel,
        request: AuthorizationRequest,
        approved_scopes: list[str],
        decision: str,
        folder: FolderSelection | None = None,
    ) -> str:
        """Apply the decision and return the redirect target.

        ``folder`` is omitted by the raw OIDC authorize endpoint, which only
        records consent; the hosted page and the SPA consent API also persist
        the folder/history binding.
        """
        view = await self.build_view(db, request)
        target = await complete_authorization(
            db,
            user=user,
            view=view,
            approved_scopes=approved_scopes,
            decision=decision,
        )

        if decision != "approve" or folder is None:
            await db.commit()
            return target

        await self._bind_folder(db, user=user, view=view, folder=folder)
        await db.commit()
        return target

    async def _bind_folder(
        self,
        db: AsyncSession,
        *,
        user: UserModel,
        view: AuthorizationView,
        folder: FolderSelection,
    ) -> None:
        if folder.enforce_ownership:
            folders = await self._resource_policy.list_folders(user.id)
            owned = {str(item.get("id")) for item in folders}
            if folder.folder_access == "FOLDER" and (
                not folder.folder_id or folder.folder_id not in owned
            ):
                raise InvalidFolderSelectionError(
                    "Choose a folder you own, or allow access to all folders.",
                    folders=folders,
                )
        elif folder.folder_access == "FOLDER" and not folder.folder_id:
            raise InvalidFolderScopeError(
                "Choose a folder when restricting access to one folder."
            )

        grant = await grants.get_grant_for_user_client(
            db, user_id=user.id, client_id=view.client.client_id
        )
        if grant is None:
            return

        history_scope = (
            folder.history_scope if folder.history_scope in {"AGENT", "ALL"} else "AGENT"
        )
        await self._resource_policy.set_grant_folder_scope(
            grant_id=grant.id,
            user_id=user.id,
            folder_access="FOLDER" if folder.folder_access == "FOLDER" else "ALL",
            folder_id=folder.folder_id if folder.folder_access == "FOLDER" else None,
            history_scope=history_scope,
        )
