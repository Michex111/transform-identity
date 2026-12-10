"""OAuth 2.1 / OpenID Connect protocol endpoints.

The handler bodies are transport: form parsing, client authentication through
``services.client_auth``, dynamic registration through
``services.client_registration``, and redirect vs JSON error shaping. PKCE, code
redemption, token signing, rotation and revocation live in
:mod:`transform_identity.services.oidc` and the grant/client services.

OAuth errors always use ``{"error", "error_description"}``. Invalid client /
user checks use one generic message so the endpoint is not an existence oracle.
"""

from __future__ import annotations

import time
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from transform_identity.api.deps import (
    ClientRegistrationServiceDep,
    ConsentServiceDep,
    DBSession,
    OAuthClientAuthenticatorDep,
    OptionalUser,
    oauth2_scheme,
)
from transform_identity.api.routers.pages import (
    _binding,
    render_consent,
    render_error,
    verify_csrf_token,
)
from transform_identity.services import oidc as oidc_service
from transform_identity.services.client_auth import BASIC_CHALLENGE
from transform_identity.services.consent import AuthorizationRequest
from transform_identity.services.oauth_clients import CONFIDENTIAL_AUTH_METHODS
from transform_identity.services.oidc import (
    OAuthError,
    build_redirect_uri,
)

router = APIRouter(tags=["oidc"])


# ---------------------------------------------------------------------------
# Error / auth helpers
# ---------------------------------------------------------------------------


def _oauth_error_response(exc: OAuthError) -> JSONResponse:
    payload: dict[str, str] = {"error": exc.error}
    if exc.description:
        payload["error_description"] = exc.description
    return JSONResponse(payload, status_code=exc.status_code, headers=exc.headers)


def _invalid_client() -> OAuthError:
    return OAuthError(
        "invalid_client",
        "Client authentication failed.",
        status_code=401,
        headers=BASIC_CHALLENGE,
    )


def _invalid_request(description: str) -> OAuthError:
    return OAuthError("invalid_request", description)


def _login_redirect(request: Request) -> RedirectResponse:
    from urllib.parse import quote

    return_to = request.url.path
    if request.url.query:
        return_to = f"{return_to}?{request.url.query}"
    return RedirectResponse(
        url=f"/login?return_to={quote(return_to, safe='')}", status_code=302
    )


def _authorize_error_redirect(
    redirect_uri: str, exc: OAuthError, state: str | None
) -> RedirectResponse:
    return RedirectResponse(
        url=build_redirect_uri(
            redirect_uri,
            error=exc.error,
            error_description=exc.description,
            state=state or None,
        ),
        status_code=302,
    )


def _authorization_request(
    *,
    client_id: str,
    redirect_uri: str,
    response_type: str,
    scope: str,
    code_challenge: str,
    code_challenge_method: str,
    resource: str,
    nonce: str,
    state: str,
) -> AuthorizationRequest:
    return AuthorizationRequest(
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


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------


@router.get("/oauth/authorize", response_model=None)
async def authorize_get(
    request: Request,
    db: DBSession,
    user: OptionalUser,
    service: ConsentServiceDep,
    client_id: str = "",
    redirect_uri: str = "",
    response_type: str = "code",
    scope: str = "",
    state: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "S256",
    resource: str = "",
    nonce: str = "",
) -> HTMLResponse | JSONResponse | RedirectResponse:
    if user is None:
        return _login_redirect(request)

    try:
        view = await service.build_view(
            db,
            _authorization_request(
                client_id=client_id,
                redirect_uri=redirect_uri,
                response_type=response_type,
                scope=scope,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                resource=resource,
                nonce=nonce,
                state=state,
            ),
        )
    except OAuthError as exc:
        if exc.redirect_uri:
            return _authorize_error_redirect(exc.redirect_uri, exc, state)
        return _oauth_error_response(exc)
    return render_consent(request, view=view)


@router.post("/oauth/authorize", response_model=None)
async def authorize_post(
    request: Request,
    db: DBSession,
    user: OptionalUser,
    service: ConsentServiceDep,
    client_id: Annotated[str, Form()] = "",
    redirect_uri: Annotated[str, Form()] = "",
    response_type: Annotated[str, Form()] = "code",
    requested_scope: Annotated[str, Form()] = "",
    code_challenge: Annotated[str, Form()] = "",
    code_challenge_method: Annotated[str, Form()] = "S256",
    resource: Annotated[str, Form()] = "",
    nonce: Annotated[str, Form()] = "",
    state: Annotated[str, Form()] = "",
    decision: Annotated[str, Form()] = "deny",
    scope: Annotated[list[str], Form()] = [],  # noqa: B006 - FastAPI copies defaults
    csrf_token: Annotated[str, Form()] = "",
) -> HTMLResponse | JSONResponse | RedirectResponse:
    if user is None:
        return _login_redirect(request)

    if not verify_csrf_token(csrf_token, _binding(request)):
        return render_error(
            request,
            status_code=400,
            title="Your consent form expired",
            message="Please reload the authorization request and try again.",
        )

    try:
        target = await service.approve(
            db,
            user=user,
            request=_authorization_request(
                client_id=client_id,
                redirect_uri=redirect_uri,
                response_type=response_type,
                scope=requested_scope,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                resource=resource,
                nonce=nonce,
                state=state,
            ),
            approved_scopes=scope,
            decision=decision,
        )
    except OAuthError as exc:
        if exc.redirect_uri:
            return _authorize_error_redirect(exc.redirect_uri, exc, state)
        return _oauth_error_response(exc)

    return RedirectResponse(url=target, status_code=302)


# ---------------------------------------------------------------------------
# Token
# ---------------------------------------------------------------------------


@router.post("/oauth/token", response_model=None)
async def token(
    request: Request,
    db: DBSession,
    authenticator: OAuthClientAuthenticatorDep,
    grant_type: Annotated[str | None, Form()] = None,
    code: Annotated[str | None, Form()] = None,
    redirect_uri: Annotated[str | None, Form()] = None,
    code_verifier: Annotated[str | None, Form()] = None,
    refresh_token: Annotated[str | None, Form()] = None,
    scope: Annotated[str | None, Form()] = None,
    resource: Annotated[str | None, Form()] = None,
    client_id: Annotated[str | None, Form()] = None,
    client_secret: Annotated[str | None, Form()] = None,
) -> JSONResponse:
    try:
        if not grant_type:
            raise _invalid_request("grant_type is required.")
        if grant_type == "authorization_code":
            client = await authenticator.authenticate(
                db,
                authorization_header=request.headers.get("Authorization", ""),
                form_client_id=client_id,
                form_client_secret=client_secret,
                require_secret=False,
            )
            if not code:
                raise _invalid_request("code is required.")
            result = await oidc_service.exchange_authorization_code(
                db,
                code=code,
                client=client,
                redirect_uri=redirect_uri,
                code_verifier=code_verifier,
                resource=resource,
            )
        elif grant_type == "refresh_token":
            client = await authenticator.authenticate(
                db,
                authorization_header=request.headers.get("Authorization", ""),
                form_client_id=client_id,
                form_client_secret=client_secret,
                require_secret=False,
            )
            if not refresh_token:
                raise _invalid_request("refresh_token is required.")
            result = await oidc_service.rotate_refresh_token(
                db,
                refresh_token=refresh_token,
                client=client,
                scopes=[value for value in (scope or "").split() if value] or None,
                resource=resource,
            )
        elif grant_type == "client_credentials":
            client = await authenticator.authenticate(
                db,
                authorization_header=request.headers.get("Authorization", ""),
                form_client_id=client_id,
                form_client_secret=client_secret,
                require_secret=True,
            )
            if (
                client.token_endpoint_auth_method not in CONFIDENTIAL_AUTH_METHODS
                and not client.client_secret_hash
            ):
                raise _invalid_client()
            result = await oidc_service.issue_client_credentials_token(
                db, client=client, scope=scope, resource=resource
            )
        else:
            raise OAuthError(
                "unsupported_grant_type",
                "The requested grant type is not supported.",
            )
        await db.commit()
        return JSONResponse(result)
    except OAuthError as exc:
        return _oauth_error_response(exc)


# ---------------------------------------------------------------------------
# Userinfo
# ---------------------------------------------------------------------------


@router.get("/oauth/userinfo", response_model=None)
async def userinfo(
    db: DBSession,
    token: Annotated[str | None, Depends(oauth2_scheme)],
) -> JSONResponse:
    if not token:
        return _oauth_error_response(
            OAuthError(
                "invalid_token",
                "An access token is required.",
                status_code=401,
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )
        )
    try:
        claims = await oidc_service.userinfo(db, token=token)
    except OAuthError as exc:
        return _oauth_error_response(exc)
    return JSONResponse(claims)


# ---------------------------------------------------------------------------
# Introspection / revocation
# ---------------------------------------------------------------------------


@router.post("/oauth/introspect", response_model=None)
async def introspect(
    request: Request,
    db: DBSession,
    authenticator: OAuthClientAuthenticatorDep,
    token: Annotated[str | None, Form()] = None,
    token_type_hint: Annotated[str | None, Form()] = None,
) -> JSONResponse:
    try:
        await authenticator.authenticate_introspection(
            db, authorization_header=request.headers.get("Authorization", "")
        )
    except OAuthError as exc:
        return _oauth_error_response(exc)

    if not token:
        return _oauth_error_response(_invalid_request("token is required."))
    result = await oidc_service.introspect_token(
        db, token=token, token_type_hint=token_type_hint
    )
    await db.commit()
    return JSONResponse(result)


@router.post("/oauth/revoke", response_model=None)
async def revoke(
    request: Request,
    db: DBSession,
    authenticator: OAuthClientAuthenticatorDep,
    token: Annotated[str | None, Form()] = None,
    token_type_hint: Annotated[str | None, Form()] = None,
    client_id: Annotated[str | None, Form()] = None,
    client_secret: Annotated[str | None, Form()] = None,
) -> Response:
    try:
        client = await authenticator.authenticate(
            db,
            authorization_header=request.headers.get("Authorization", ""),
            form_client_id=client_id,
            form_client_secret=client_secret,
            require_secret=False,
        )
    except OAuthError as exc:
        return _oauth_error_response(exc)

    if not token:
        return _oauth_error_response(_invalid_request("token is required."))
    await oidc_service.revoke_token(
        db, token=token, client=client, token_type_hint=token_type_hint
    )
    await db.commit()
    # RFC 7009: always 200, even for an unknown token.
    return Response(status_code=200)


# ---------------------------------------------------------------------------
# Dynamic registration (public clients only)
# ---------------------------------------------------------------------------


@router.post("/oauth/register", response_model=None)
async def register(
    request: Request,
    db: DBSession,
    service: ClientRegistrationServiceDep,
) -> JSONResponse:
    host = request.client.host if request.client else "unknown"
    try:
        body = await request.json()
    except ValueError:
        return _oauth_error_response(
            OAuthError("invalid_client_metadata", "The request body must be JSON.")
        )

    try:
        client = await service.register(db, host=host, body=body)
    except OAuthError as exc:
        return _oauth_error_response(exc)

    response: dict[str, object] = {
        "client_id": client.client_id,
        "client_id_issued_at": int(time.time()),
        "client_name": client.client_name,
        "redirect_uris": client.redirect_uris,
        "grant_types": client.grant_types,
        "response_types": client.response_types,
        "token_endpoint_auth_method": client.token_endpoint_auth_method or "none",
        "scope": client.scope,
    }
    return JSONResponse(response, status_code=201)
