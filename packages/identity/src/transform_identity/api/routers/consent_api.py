"""JSON consent API for the SPA.

The hosted HTML consent page is the primary flow, but the SPA used to call
``GET/POST /api/v1/mcp/authorize`` on transform-api. These endpoints keep that
contract working with the same server-side validation: the approval is
intersected with the scopes that were displayed, the client and redirect URI are
re-validated on POST, and folder policy is written to transform by ``grant_id``.
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Query, status
from pydantic import BaseModel, Field

from transform_identity.api.deps import CurrentUser, DBSession
from transform_identity.api.errors import api_error
from transform_identity.services import grants, transform_client
from transform_identity.services.oidc import (
    OAuthError,
    build_authorization_view,
    complete_authorization,
)

router = APIRouter(prefix="/api/v1/mcp", tags=["consent"])

_SCOPE_DESCRIPTIONS = {
    "documents.read": "Read your documents",
    "documents.convert": "Convert your documents",
    "documents.write": "Save converted documents",
    "documents.delete": "Delete documents",
    "workspaces.read": "View your cloud workspaces",
    "workspaces.execute": "Run code in your cloud workspaces",
    "profile": "Read your basic profile",
    "email": "Read your email address",
    "offline_access": "Stay connected when the app is closed",
}


class ScopeOption(BaseModel):
    name: str
    description: str


class ConsentRequestResponse(BaseModel):
    client_id: str
    client_name: str
    redirect_uri: str
    state: str | None = None
    scopes: list[ScopeOption]
    folder_access: str = "ALL"
    folder_id: str | None = None
    history_scope: str = "AGENT"
    folders: list[dict[str, str]] = Field(default_factory=list)


class ConsentApprovalRequest(BaseModel):
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: Literal["S256"] = "S256"
    response_type: Literal["code"] = "code"
    requested_scope: str = ""
    approved_scopes: list[str] = Field(default_factory=list)
    state: str | None = None
    resource: str | None = None
    nonce: str | None = None
    decision: Literal["approve", "deny"] = "deny"
    folder_access: Literal["ALL", "FOLDER"] = "ALL"
    folder_id: str | None = Field(default=None, max_length=64)
    history_scope: Literal["AGENT", "ALL"] = "AGENT"


class ConsentApprovalResponse(BaseModel):
    redirect_url: str


def _options(scopes: tuple[str, ...]) -> list[ScopeOption]:
    return [
        ScopeOption(
            name=scope,
            description=_SCOPE_DESCRIPTIONS.get(scope, f"Use the “{scope}” permission."),
        )
        for scope in scopes
    ]


@router.get("/authorize", response_model=ConsentRequestResponse)
async def describe_authorization(
    current_user: CurrentUser,
    db: DBSession,
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    response_type: str = "code",
    scope: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "S256",
    resource: str = "",
    nonce: str = "",
    state: str = "",
) -> ConsentRequestResponse:
    """What the SPA should display before the user approves."""
    try:
        view = await build_authorization_view(
            db,
            client_id=client_id,
            redirect_uri=redirect_uri,
            response_type=response_type,
            scope=scope,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            resource=resource or None,
            state=state or None,
            nonce=nonce or None,
        )
    except OAuthError as exc:
        raise api_error(
            exc.status_code, exc.error.upper(), exc.description or "Invalid request."
        ) from None
    folders = await transform_client.list_folders(current_user.id)
    return ConsentRequestResponse(
        client_id=view.client.client_id,
        client_name=view.client.client_name,
        redirect_uri=view.redirect_uri,
        state=view.state,
        scopes=_options(view.scopes),
        folders=[{"id": str(f.get("id")), "name": str(f.get("name", ""))} for f in folders],
    )


@router.post("/authorize", response_model=ConsentApprovalResponse)
async def approve_authorization(
    payload: ConsentApprovalRequest,
    current_user: CurrentUser,
    db: DBSession,
) -> ConsentApprovalResponse:
    """Apply the decision and return where the browser should go next."""
    try:
        view = await build_authorization_view(
            db,
            client_id=payload.client_id,
            redirect_uri=payload.redirect_uri,
            response_type=payload.response_type,
            scope=payload.requested_scope,
            code_challenge=payload.code_challenge,
            code_challenge_method=payload.code_challenge_method,
            resource=payload.resource,
            state=payload.state,
            nonce=payload.nonce,
        )
    except OAuthError as exc:
        raise api_error(
            exc.status_code, exc.error.upper(), exc.description or "Invalid request."
        ) from None

    if payload.folder_access == "FOLDER" and not payload.folder_id:
        raise api_error(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "INVALID_FOLDER_SCOPE",
            "Choose a folder when restricting access to one folder.",
        )

    target = await complete_authorization(
        db,
        user=current_user,
        view=view,
        approved_scopes=payload.approved_scopes,
        decision=payload.decision,
    )

    if payload.decision == "approve":
        grant = await grants.get_grant_for_user_client(
            db, user_id=current_user.id, client_id=view.client.client_id
        )
        if grant is not None:
            await transform_client.set_grant_folder_scope(
                grant_id=grant.id,
                user_id=current_user.id,
                folder_access=payload.folder_access,
                folder_id=payload.folder_id if payload.folder_access == "FOLDER" else None,
                history_scope=payload.history_scope,
            )

    await db.commit()
    return ConsentApprovalResponse(redirect_url=target)
