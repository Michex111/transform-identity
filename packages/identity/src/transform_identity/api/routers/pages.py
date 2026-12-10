"""Hosted login, consent and logout pages.

These are server-rendered forms for the browser flow, deliberately separate from the SPA's
JSON API.  They are the only place a password is typed into this service and the only place
the signed session cookie is minted.

Security properties:

* the session cookie is ``HttpOnly``, ``SameSite=Lax``, ``Path=/`` and ``Secure`` whenever
  the issuer is HTTPS;
* every state-changing form carries a signed CSRF token bound to the current session cookie
  (or, before login, to an anonymous CSRF cookie);
* login redirects only to a local path — an absolute or protocol-relative ``return_to`` is
  discarded, so the form cannot be used as an open redirector;
* Jinja2 autoescaping is on, so client names and scope values cannot inject markup.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, URLSafeTimedSerializer

from transform_identity.api.deps import DBSession, OptionalUser, SessionSignerDep
from transform_identity.config import get_settings
from transform_identity.security.session import SessionData
from transform_identity.services import grants, transform_client, users
from transform_identity.services.errors import (
    AccountInactiveError,
    EmailNotVerifiedError,
    InvalidCredentialsError,
)
from transform_identity.services.oidc import (
    AuthorizationView,
    OAuthError,
    build_authorization_view,
    build_redirect_uri,
    complete_authorization,
)

router = APIRouter(tags=["pages"], include_in_schema=False)

_TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

CSRF_COOKIE_NAME = "identity_csrf"
_CSRF_SALT = "transform-identity-csrf"
_CSRF_MAX_AGE_SECONDS = 3600
_GENERIC_LOGIN_ERROR = "Invalid username or password."

_SCOPE_DESCRIPTIONS: dict[str, str] = {
    "openid": "Confirm your identity and sign you in.",
    "profile": "Read your display name and username.",
    "email": "Read your email address and verification status.",
    "phone": "Read your verified phone number.",
    "offline_access": "Stay connected while you are not using the application.",
    "api:full": "Use the Transform API with your account permissions.",
    "documents.read": "Read your documents and conversion history.",
    "documents.convert": "Start document conversions.",
    "documents.write": "Create and modify documents.",
    "documents.delete": "Permanently delete documents.",
    "workspaces.read": "Read your workspaces.",
    "workspaces.execute": "Run code in your workspaces.",
}


# ---------------------------------------------------------------------------
# CSRF and cookie helpers
# ---------------------------------------------------------------------------


def _csrf_serializer() -> URLSafeTimedSerializer:
    secret = get_settings().SESSION_SECRET.get_secret_value()
    return URLSafeTimedSerializer(
        secret,
        salt=_CSRF_SALT,
        signer_kwargs={"digest_method": hashlib.sha256},
    )


def _cookie_secure() -> bool:
    return get_settings().IDENTITY_ISSUER.startswith("https://")


def _cookie_options() -> dict[str, Any]:
    return {
        "httponly": True,
        "secure": _cookie_secure(),
        "samesite": "lax",
        "path": "/",
    }


def _binding(request: Request) -> str:
    """The value a CSRF token is bound to.

    A signed-in browser binds to its session cookie; the login form (sent before a session
    exists) binds to an anonymous CSRF cookie instead.
    """
    session_cookie = request.cookies.get(get_settings().SESSION_COOKIE_NAME)
    if session_cookie:
        return session_cookie
    return request.cookies.get(CSRF_COOKIE_NAME, "")


def _prepare_binding(request: Request) -> tuple[str, str | None]:
    """Return ``(binding, new_csrf_cookie)``; a new cookie is only proposed when missing."""
    binding = _binding(request)
    if binding:
        return binding, None
    nonce = secrets.token_urlsafe(32)
    return nonce, nonce


def _binding_digest(binding: str) -> str:
    return hashlib.sha256(binding.encode("utf-8")).hexdigest()


def issue_csrf_token(binding: str) -> str:
    return _csrf_serializer().dumps({"b": _binding_digest(binding)})


def verify_csrf_token(token: str, binding: str) -> bool:
    if not token or not binding:
        return False
    try:
        payload = _csrf_serializer().loads(token, max_age=_CSRF_MAX_AGE_SECONDS)
    except BadSignature:
        return False
    if not isinstance(payload, dict):
        return False
    expected = _binding_digest(binding)
    provided = payload.get("b")
    return isinstance(provided, str) and hmac.compare_digest(provided, expected)


def _set_csrf_cookie(response: HTMLResponse, value: str) -> None:
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=value,
        max_age=_CSRF_MAX_AGE_SECONDS,
        **_cookie_options(),
    )


def _set_session_cookie(response: RedirectResponse, value: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key=settings.SESSION_COOKIE_NAME,
        value=value,
        max_age=settings.SESSION_TTL_HOURS * 3600,
        **_cookie_options(),
    )


def _clear_session_cookie(response: RedirectResponse) -> None:
    settings = get_settings()
    response.delete_cookie(
        key=settings.SESSION_COOKIE_NAME, path="/", secure=_cookie_secure()
    )
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/", secure=_cookie_secure())


def safe_return_to(value: str | None) -> str | None:
    """Allow only a local absolute path.

    ``//evil.example`` is protocol-relative and must be rejected along with anything that
    carries a scheme; ``/\\evil`` is normalised by some browsers and is rejected too.
    """
    if not value:
        return None
    candidate = value.strip()
    if not candidate.startswith("/"):
        return None
    if candidate.startswith("//") or candidate.startswith("/\\"):
        return None
    if "\\" in candidate or "\r" in candidate or "\n" in candidate:
        return None
    return candidate


def _redirect_to_login(request: Request) -> RedirectResponse:
    return_to = request.url.path
    if request.url.query:
        return_to = f"{return_to}?{request.url.query}"
    return RedirectResponse(
        url=f"/login?return_to={quote(return_to, safe='')}", status_code=302
    )


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def describe_scopes(scopes: list[str] | tuple[str, ...]) -> list[dict[str, str]]:
    return [
        {
            "name": scope,
            "description": _SCOPE_DESCRIPTIONS.get(
                scope, f"Use the \u201c{scope}\u201d permission."
            ),
        }
        for scope in scopes
    ]


def render_login(
    request: Request,
    *,
    return_to: str = "",
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    binding, new_cookie = _prepare_binding(request)
    response = templates.TemplateResponse(
        request,
        "login.html",
        {
            "csrf_token": issue_csrf_token(binding),
            "return_to": safe_return_to(return_to) or "",
            "error": error,
        },
        status_code=status_code,
    )
    if new_cookie is not None:
        _set_csrf_cookie(response, new_cookie)
    return response


def render_consent(
    request: Request,
    *,
    view: AuthorizationView,
    folders: list[dict[str, Any]] | None = None,
    error: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    settings = get_settings()
    binding, new_cookie = _prepare_binding(request)
    response = templates.TemplateResponse(
        request,
        "consent.html",
        {
            "csrf_token": issue_csrf_token(binding),
            "client_name": view.client.client_name,
            "client_id": view.client.client_id,
            "redirect_uri": view.redirect_uri,
            "state": view.state or "",
            "code_challenge": view.code_challenge,
            "resource": view.resource or "",
            "nonce": view.nonce or "",
            # The validated original request, so POST can re-derive the same view and the
            # approved checkboxes can only narrow it.
            "requested_scope": " ".join(view.scopes),
            "scopes": describe_scopes(view.scopes),
            "folders": folders or [],
            "folder_settings_url": (
                f"{settings.APP_BASE_URL.rstrip('/')}/settings/connected-apps"
            ),
            "error": error,
        },
        status_code=status_code,
    )
    if new_cookie is not None:
        _set_csrf_cookie(response, new_cookie)
    return response


def render_error(
    request: Request,
    *,
    status_code: int,
    title: str,
    message: str,
    detail: str | None = None,
) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "error.html",
        {
            "status_code": status_code,
            "title": title,
            "message": message,
            "detail": detail,
            "dev": not get_settings().is_production,
        },
        status_code=status_code,
    )


# ---------------------------------------------------------------------------
# Login / logout
# ---------------------------------------------------------------------------


@router.get("/login", response_model=None)
async def login_page(request: Request, return_to: str = "") -> HTMLResponse:
    return render_login(request, return_to=return_to)


@router.post("/login", response_model=None)
async def login_submit(
    request: Request,
    db: DBSession,
    signer: SessionSignerDep,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
    return_to: Annotated[str, Form()] = "",
    csrf_token: Annotated[str, Form()] = "",
) -> HTMLResponse | RedirectResponse:
    binding, _ = _prepare_binding(request)
    if not verify_csrf_token(csrf_token, binding):
        return render_login(
            request,
            return_to=return_to,
            error="Your sign-in form expired. Please try again.",
            status_code=400,
        )

    try:
        user = await users.authenticate_credentials(db, username, password)
    except EmailNotVerifiedError:
        return render_login(
            request,
            return_to=return_to,
            error="Please verify your email address before signing in.",
        )
    except (InvalidCredentialsError, AccountInactiveError):
        # One message for every failure — never an account-existence oracle.
        return render_login(request, return_to=return_to, error=_GENERIC_LOGIN_ERROR)

    session = SessionData(user_id=user.id, auth_time=int(time.time()))
    destination = safe_return_to(return_to) or "/"
    response = RedirectResponse(url=destination, status_code=303)
    _set_session_cookie(response, signer.dumps(session))
    return response


@router.post("/logout", response_model=None)
async def logout(request: Request) -> RedirectResponse:
    response = RedirectResponse(url="/login", status_code=303)
    _clear_session_cookie(response)
    return response


# ---------------------------------------------------------------------------
# Consent
# ---------------------------------------------------------------------------


@router.get("/consent", response_model=None)
async def consent_page(
    request: Request,
    db: DBSession,
    user: OptionalUser,
    client_id: str,
    redirect_uri: str,
    response_type: str = "code",
    scope: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "S256",
    resource: str = "",
    nonce: str = "",
    state: str = "",
) -> HTMLResponse | RedirectResponse:
    if user is None:
        return _redirect_to_login(request)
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
        return render_error(
            request,
            status_code=exc.status_code,
            title="Authorization request could not be completed",
            message=exc.description or "The request is invalid.",
        )
    folders = await transform_client.list_folders(user.id)
    return render_consent(request, view=view, folders=folders)


@router.post("/consent", response_model=None)
async def consent_submit(
    request: Request,
    db: DBSession,
    user: OptionalUser,
    client_id: Annotated[str, Form()],
    redirect_uri: Annotated[str, Form()],
    response_type: Annotated[str, Form()] = "code",
    requested_scope: Annotated[str, Form()] = "",
    code_challenge: Annotated[str, Form()] = "",
    code_challenge_method: Annotated[str, Form()] = "S256",
    resource: Annotated[str, Form()] = "",
    nonce: Annotated[str, Form()] = "",
    state: Annotated[str, Form()] = "",
    decision: Annotated[str, Form()] = "deny",
    scope: Annotated[list[str], Form()] = [],  # noqa: B006 - FastAPI copies defaults
    folder_access: Annotated[str, Form()] = "ALL",
    folder_id: Annotated[str, Form()] = "",
    history_scope: Annotated[str, Form()] = "AGENT",
    csrf_token: Annotated[str, Form()] = "",
) -> HTMLResponse | RedirectResponse:
    if user is None:
        return _redirect_to_login(request)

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
            return RedirectResponse(
                url=build_redirect_uri(
                    exc.redirect_uri,
                    error=exc.error,
                    error_description=exc.description,
                    state=state or None,
                ),
                status_code=302,
            )
        return render_error(
            request,
            status_code=exc.status_code,
            title="Authorization request could not be completed",
            message=exc.description or "The request is invalid.",
        )

    target = await complete_authorization(
        db,
        user=user,
        view=view,
        approved_scopes=scope,
        decision=decision,
    )

    if decision == "approve":
        folders = await transform_client.list_folders(user.id)
        selected_folder = folder_id if folder_access == "FOLDER" else None
        if folder_access == "FOLDER" and selected_folder not in {
            str(folder.get("id")) for folder in folders
        }:
            return render_consent(
                request,
                view=view,
                folders=folders,
                error="Choose a folder you own, or allow access to all folders.",
                status_code=400,
            )
        grant = await grants.get_grant_for_user_client(
            db, user_id=user.id, client_id=view.client.client_id
        )
        if grant is not None:
            await transform_client.set_grant_folder_scope(
                grant_id=grant.id,
                user_id=user.id,
                folder_access="FOLDER" if selected_folder else "ALL",
                folder_id=selected_folder,
                history_scope=history_scope if history_scope in {"AGENT", "ALL"} else "AGENT",
            )

    await db.commit()
    return RedirectResponse(url=target, status_code=302)
