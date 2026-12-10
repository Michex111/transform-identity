"""JSON consent API for the SPA.

The endpoints keep the SPA contract and the same server-side validation:
approval is intersected with the scopes that were displayed, the client and
redirect URI are re-validated on POST, and folder policy is written to transform
by ``grant_id``. That orchestration lives in ``services.consent``.
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel, Field

from transform_identity.api.deps import ConsentServiceDep, CurrentUser, DBSession
from transform_identity.api.errors import api_error
from transform_identity.services.consent import AuthorizationRequest, FolderSelection
from transform_identity.services.oidc import OAuthError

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


def _oauth_http_error(exc: OAuthError) -> Exception:
    return api_error(
        exc.status_code, exc.error.upper(), exc.description or "Invalid request."
    )


@router.get("/authorize", response_model=ConsentRequestResponse)
async def describe_authorization(
    current_user: CurrentUser,
    db: DBSession,
    service: ConsentServiceDep,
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
        context = await service.describe(
            db,
            user_id=current_user.id,
            request=AuthorizationRequest(
                client_id=client_id,
                redirect_uri=redirect_uri,
                response_type=response_type,
                scope=scope,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                resource=resource or None,
                state=state or None,
                nonce=nonce or None,
            ),
        )
    except OAuthError as exc:
        raise _oauth_http_error(exc) from None

    return ConsentRequestResponse(
        client_id=context.view.client.client_id,
        client_name=context.view.client.client_name,
        redirect_uri=context.view.redirect_uri,
        state=context.view.state,
        scopes=_options(context.view.scopes),
        folders=[
            {"id": str(folder.get("id")), "name": str(folder.get("name", ""))}
            for folder in context.folders
        ],
    )


@router.post("/authorize", response_model=ConsentApprovalResponse)
async def approve_authorization(
    payload: ConsentApprovalRequest,
    current_user: CurrentUser,
    db: DBSession,
    service: ConsentServiceDep,
) -> ConsentApprovalResponse:
    """Apply the decision and return where the browser should go next."""
    try:
        target = await service.approve(
            db,
            user=current_user,
            request=AuthorizationRequest(
                client_id=payload.client_id,
                redirect_uri=payload.redirect_uri,
                response_type=payload.response_type,
                scope=payload.requested_scope,
                code_challenge=payload.code_challenge,
                code_challenge_method=payload.code_challenge_method,
                resource=payload.resource,
                state=payload.state,
                nonce=payload.nonce,
            ),
            approved_scopes=payload.approved_scopes,
            decision=payload.decision,
            folder=FolderSelection(
                folder_access=payload.folder_access,
                folder_id=payload.folder_id,
                history_scope=payload.history_scope,
            ),
        )
    except OAuthError as exc:
        raise _oauth_http_error(exc) from None

    return ConsentApprovalResponse(redirect_url=target)
