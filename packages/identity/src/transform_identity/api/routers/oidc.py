"""OAuth 2.1 / OpenID Connect protocol endpoints.

The handler bodies are intentionally thin: validation, PKCE, code redemption, token signing,
rotation and revocation live in :mod:`transform_identity.services.oidc` and the grant/client
services.  What is here is transport: form parsing, client authentication, redirect vs JSON
error shaping.

OAuth errors always use ``{"error", "error_description"}``.  Invalid client / user checks use
one generic message so the endpoint is not an existence oracle.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import time
from typing import Annotated
from urllib.parse import unquote_plus

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import ValidationError

from transform_identity.api.deps import DBSession, OptionalUser, oauth2_scheme
from transform_identity.api.routers.pages import (
    _binding,
    render_consent,
    render_error,
    verify_csrf_token,
)
from transform_identity.config import get_settings
from transform_identity.models import OAuthClientModel
from transform_identity.schemas.oidc import ClientRegistrationRequest
from transform_identity.services import oauth_clients
from transform_identity.services import oidc as oidc_service
from transform_identity.services.oauth_clients import (
    CONFIDENTIAL_AUTH_METHODS,
    DEFAULT_SCOPES,
    validate_redirect_uris,
)
from transform_identity.services.oidc import (
    OAuthError,
    build_authorization_view,
    build_redirect_uri,
)

router = APIRouter(tags=["oidc"])

_BASIC_CHALLENGE = {"WWW-Authenticate": 'Basic realm="oauth"'}

#: Logical rate limit for open dynamic registration.  Deliberately in-process and
#: best-effort: registration is idempotent-ish and cheap, but a burst of thousands of rows is
#: not.  A shared Redis limiter is a Wave-2 concern; this still stops a trivial loop.
_REGISTER_WINDOW_SECONDS = 60.0
_REGISTER_LIMIT = 20
_register_hits: dict[str, list[float]] = {}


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
        headers=_BASIC_CHALLENGE,
    )


def _invalid_request(description: str) -> OAuthError:
    return OAuthError("invalid_request", description)


def _parse_basic_auth(request: Request) -> tuple[str, str] | None:
    header = request.headers.get("Authorization", "")
    scheme, _, encoded = header.partition(" ")
    if scheme.lower() != "basic" or not encoded:
        return None
    try:
        decoded = base64.b64decode(encoded.strip(), validate=True).decode("utf-8")
    except ValueError:
        return None
    client_id, separator, secret = decoded.partition(":")
    if not separator:
        return None
    # RFC 6749 §2.3.1: form-encode before Base64, so '+' and '/' are percent-encoded.
    return unquote_plus(client_id), unquote_plus(secret)


async def _resolve_client(
    db: DBSession,
    request: Request,
    *,
    form_client_id: str | None,
    form_client_secret: str | None,
    require_secret: bool,
) -> OAuthClientModel:
    """Authenticate the calling client from Basic auth or form parameters."""
    basic = _parse_basic_auth(request)
    if basic is not None:
        client_id, secret = basic
        if (form_client_id and form_client_id != client_id) or form_client_secret:
            raise _invalid_client()
    else:
        client_id = form_client_id or ""
        secret = form_client_secret or ""

    client = await oauth_clients.get_client(db, client_id)
    if client is None:
        raise _invalid_client()

    if client.client_secret_hash:
        # Argon2 verification is CPU-bound; keep it off the event loop.
        if not secret or not await asyncio.to_thread(
            oauth_clients.verify_client_secret, client, secret
        ):
            raise _invalid_client()
    elif require_secret:
        # Public clients cannot use client_credentials.
        raise _invalid_client()

    return client


async def _authenticate_introspection_client(db: DBSession, request: Request) -> None:
    """RFC 7662 caller auth: the configured gateway client or any confidential client."""
    basic = _parse_basic_auth(request)
    if basic is None:
        raise _invalid_client()
    client_id, secret = basic
    settings = get_settings()
    if client_id == settings.INTROSPECTION_CLIENT_ID:
        expected = settings.INTROSPECTION_CLIENT_SECRET.get_secret_value()
        if hmac.compare_digest(secret, expected):
            return
        raise _invalid_client()
    client = await oauth_clients.get_client(db, client_id)
    if client is None or not client.client_secret_hash:
        raise _invalid_client()
    if not await asyncio.to_thread(oauth_clients.verify_client_secret, client, secret):
        raise _invalid_client()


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


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------


@router.get("/oauth/authorize", response_model=None)
async def authorize_get(
    request: Request,
    db: DBSession,
    user: OptionalUser,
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
        if exc.redirect_uri:
            return _authorize_error_redirect(exc.redirect_uri, exc, state)
        return _oauth_error_response(exc)
    return render_consent(request, view=view)


@router.post("/oauth/authorize", response_model=None)
async def authorize_post(
    request: Request,
    db: DBSession,
    user: OptionalUser,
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
        view = await build_authorization_view(
            db,
            client_id=client_id,
            redirect_uri=redirect_uri,
            response_type=response_type,
            scope=requested_scope,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            resource=resource or None,
            state=state or None,
            nonce=nonce or None,
        )
    except OAuthError as exc:
        if exc.redirect_uri:
            return _authorize_error_redirect(exc.redirect_uri, exc, state)
        return _oauth_error_response(exc)

    target = await oidc_service.complete_authorization(
        db,
        user=user,
        view=view,
        approved_scopes=scope,
        decision=decision,
    )
    await db.commit()
    return RedirectResponse(url=target, status_code=302)


# ---------------------------------------------------------------------------
# Token
# ---------------------------------------------------------------------------


@router.post("/oauth/token", response_model=None)
async def token(
    request: Request,
    db: DBSession,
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
            client = await _resolve_client(
                db,
                request,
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
            client = await _resolve_client(
                db,
                request,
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
            client = await _resolve_client(
                db,
                request,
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
    token: Annotated[str | None, Form()] = None,
    token_type_hint: Annotated[str | None, Form()] = None,
) -> JSONResponse:
    try:
        await _authenticate_introspection_client(db, request)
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
    token: Annotated[str | None, Form()] = None,
    token_type_hint: Annotated[str | None, Form()] = None,
    client_id: Annotated[str | None, Form()] = None,
    client_secret: Annotated[str | None, Form()] = None,
) -> Response:
    try:
        client = await _resolve_client(
            db,
            request,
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


def _register_allowed(host: str) -> bool:
    now = time.monotonic()
    hits = [hit for hit in _register_hits.get(host, []) if now - hit < _REGISTER_WINDOW_SECONDS]
    if len(hits) >= _REGISTER_LIMIT:
        _register_hits[host] = hits
        return False
    hits.append(now)
    _register_hits[host] = hits
    if len(_register_hits) > 10_000:  # bound the in-process table
        cutoff = now - _REGISTER_WINDOW_SECONDS
        for key in [k for k, v in _register_hits.items() if not v or v[-1] < cutoff]:
            _register_hits.pop(key, None)
    return True


@router.post("/oauth/register", response_model=None)
async def register(request: Request, db: DBSession) -> JSONResponse:
    host = request.client.host if request.client else "unknown"
    if not _register_allowed(host):
        return _oauth_error_response(
            OAuthError(
                "temporarily_unavailable",
                "Too many registration requests; retry later.",
                status_code=429,
            )
        )

    try:
        body = await request.json()
    except ValueError:
        return _oauth_error_response(
            OAuthError("invalid_client_metadata", "The request body must be JSON.")
        )

    try:
        payload = ClientRegistrationRequest.model_validate(body)
    except ValidationError:
        return _oauth_error_response(
            OAuthError("invalid_client_metadata", "Invalid client metadata.")
        )

    method = (payload.token_endpoint_auth_method or "none").strip() or "none"
    if method != "none":
        return _oauth_error_response(
            OAuthError(
                "invalid_client_metadata",
                "Dynamic registration is limited to public clients.",
            )
        )

    requested_grant_types = set(payload.grant_types or ["authorization_code", "refresh_token"])
    if not requested_grant_types.issubset({"authorization_code", "refresh_token"}):
        return _oauth_error_response(
            OAuthError(
                "invalid_client_metadata",
                "The requested grant types are not supported.",
            )
        )
    requested_response_types = set(payload.response_types or ["code"])
    if not requested_response_types.issubset({"code"}):
        return _oauth_error_response(
            OAuthError(
                "invalid_client_metadata",
                "The requested response types are not supported.",
            )
        )

    try:
        redirects = validate_redirect_uris(payload.redirect_uris)
    except ValueError:
        return _oauth_error_response(
            OAuthError("invalid_redirect_uri", "redirect_uris are invalid.")
        )

    scopes = [value for value in (payload.scope or "").split() if value] or list(
        DEFAULT_SCOPES
    )
    try:
        client, _ = await oauth_clients.create_client(
            db,
            client_name=payload.client_name,
            redirect_uris=redirects,
            scopes=scopes,
            token_endpoint_auth_method="none",
            is_first_party=False,
            grant_types=payload.grant_types,
            response_types=payload.response_types,
            scope=" ".join(scopes),
        )
    except ValueError:
        return _oauth_error_response(
            OAuthError("invalid_client_metadata", "Invalid client metadata.")
        )
    await db.commit()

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
