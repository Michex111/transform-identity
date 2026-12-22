"""Compatibility user API (SPA).

Paths, request shapes and status codes match the legacy transform-api so the
existing SPA keeps working. Business rules live in ``services``; this module
reads input, calls a use case and returns a schema.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, File, Response, UploadFile, status
from fastapi.security import OAuth2PasswordRequestForm

from transform_identity.adapters.email import get_email_sender
from transform_identity.adapters.sms import get_sms_sender
from transform_identity.api.deps import (
    AvatarServiceDep,
    CurrentUser,
    DBSession,
    ResourcePolicyDep,
)
from transform_identity.api.errors import api_error
from transform_identity.config import get_settings
from transform_identity.ports import EmailPort, SmsPort
from transform_identity.schemas.auth import (
    ChangePasswordRequest,
    DeleteAccountRequest,
    ForgotPasswordRequest,
    PhoneVerificationStatusResponse,
    RefreshTokenRequest,
    RequestPhoneVerificationRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    ResetPasswordResponse,
    TokenResponse,
    UpdateProfileRequest,
    UserCreateRequest,
    UserResponse,
    VerifyEmailRequest,
    VerifyEmailResponse,
    VerifyPhoneRequest,
)
from transform_identity.security.exceptions import InvalidPhoneNumber, InvalidTokenError
from transform_identity.services import (
    email_verification,
    password_reset,
    phone_verification,
    profile,
    users,
)
from transform_identity.services.avatars import MAX_AVATAR_UPLOAD_BYTES
from transform_identity.services.errors import (
    AccountInactiveError,
    AccountPurgeError,
    EmailNotVerifiedError,
    InvalidCredentialsError,
    PhoneCodeAttemptsExceededError,
    PhoneCodeExpiredError,
    PhoneCodeInvalidError,
    PhoneDeliveryError,
    PhoneNumberConflictError,
)

router = APIRouter(prefix="/api/users", tags=["users"])
user_alias_router = APIRouter(prefix="/api/v1/user", tags=["users"])

EmailSenderDep = Annotated[EmailPort, Depends(get_email_sender)]
SmsSenderDep = Annotated[SmsPort, Depends(get_sms_sender)]


# ---------------------------------------------------------------------------
# Registration and sign-in
# ---------------------------------------------------------------------------


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register_user(
    payload: UserCreateRequest,
    db: DBSession,
    email_sender: EmailSenderDep,
) -> UserResponse:
    settings = get_settings()
    user = await users.create_user(
        db,
        username=payload.username,
        email=payload.email,
        password=payload.password,
        first_name=payload.first_name,
        last_name=payload.last_name,
    )

    await email_verification.issue_and_send_verification_email(
        user=user,
        db=db,
        settings=settings,
        email_sender=email_sender,
        respect_cooldown=False,
        app=payload.app,
    )
    return users.user_response(user)


@router.post("/token", response_model=TokenResponse)
async def login_for_access_token(
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    db: DBSession,
) -> TokenResponse:
    try:
        user = await users.authenticate_credentials(
            db, form_data.username, form_data.password
        )
    except InvalidCredentialsError:
        raise api_error(
            status.HTTP_401_UNAUTHORIZED,
            "INVALID_CREDENTIALS",
            "Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
    except AccountInactiveError:
        raise api_error(
            status.HTTP_403_FORBIDDEN,
            "ACCOUNT_INACTIVE",
            "This account has been deactivated. Contact support if you think that is a mistake.",
        ) from None
    except EmailNotVerifiedError as exc:
        raise api_error(
            status.HTTP_403_FORBIDDEN,
            "EMAIL_NOT_VERIFIED",
            "Your email address is not verified yet. Open the link we emailed you to "
            "activate your account, or request a new one.",
            email=exc.email,
        ) from None

    return await users.issue_token_response(user, db=db)


@router.post("/refresh", response_model=TokenResponse)
async def refresh_access_token(payload: RefreshTokenRequest, db: DBSession) -> TokenResponse:
    try:
        return await users.refresh_token_response(db, payload.refresh_token)
    except (InvalidTokenError, InvalidCredentialsError):
        raise api_error(
            status.HTTP_401_UNAUTHORIZED,
            "INVALID_REFRESH_TOKEN",
            "Invalid or expired refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None


# ---------------------------------------------------------------------------
# Email verification and password reset
# ---------------------------------------------------------------------------


@router.post("/verify-email", response_model=VerifyEmailResponse)
async def verify_email(payload: VerifyEmailRequest, db: DBSession) -> VerifyEmailResponse:
    try:
        return await email_verification.verify_email_token(db, payload.token)
    except InvalidTokenError:
        raise api_error(
            status.HTTP_400_BAD_REQUEST,
            "INVALID_TOKEN",
            email_verification.INVALID_TOKEN_MESSAGE,
        ) from None


@router.post("/resend-verification", status_code=status.HTTP_202_ACCEPTED)
async def resend_verification_email(
    payload: ResendVerificationRequest,
    db: DBSession,
    email_sender: EmailSenderDep,
) -> dict[str, str]:
    await email_verification.resend_verification(
        db,
        email=payload.email,
        settings=get_settings(),
        email_sender=email_sender,
        app=payload.app,
    )
    return {"message": email_verification.RESEND_ACCEPTED_MESSAGE}


@router.post("/forgot-password", status_code=status.HTTP_202_ACCEPTED)
async def forgot_password(
    payload: ForgotPasswordRequest,
    db: DBSession,
    email_sender: EmailSenderDep,
) -> dict[str, str]:
    await password_reset.request_password_reset(
        db,
        email=payload.email,
        settings=get_settings(),
        email_sender=email_sender,
        app=payload.app,
    )
    return {"message": password_reset.FORGOT_PASSWORD_ACCEPTED_MESSAGE}


@router.post("/reset-password", response_model=ResetPasswordResponse)
async def reset_password(
    payload: ResetPasswordRequest, db: DBSession
) -> ResetPasswordResponse:
    try:
        return await password_reset.reset_password_with_token(
            db, payload.token, payload.new_password
        )
    except InvalidTokenError:
        raise api_error(
            status.HTTP_400_BAD_REQUEST,
            "INVALID_TOKEN",
            password_reset.INVALID_TOKEN_MESSAGE,
        ) from None


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: CurrentUser) -> UserResponse:
    return users.user_response(current_user)


@router.patch("/me", response_model=UserResponse)
async def update_profile(
    payload: UpdateProfileRequest, current_user: CurrentUser, db: DBSession
) -> UserResponse:
    return await profile.update_user_profile(
        db, current_user, payload.model_dump(exclude_unset=True)
    )


@router.post("/me/password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(
    payload: ChangePasswordRequest, current_user: CurrentUser, db: DBSession
) -> Response:
    await profile.change_user_password(
        db,
        current_user,
        current_password=payload.current_password,
        new_password=payload.new_password,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/me/avatar", response_model=UserResponse)
async def upload_avatar(
    current_user: CurrentUser,
    db: DBSession,
    avatar_service: AvatarServiceDep,
    file: Annotated[UploadFile, File()],
) -> UserResponse:
    # Read one byte past the cap so "exactly at the limit" is accepted.
    data = await file.read(MAX_AVATAR_UPLOAD_BYTES + 1)
    await avatar_service.upload(
        db, current_user, filename=file.filename or "", data=data
    )
    return users.user_response(current_user)


@router.delete("/me/avatar", response_model=UserResponse)
async def delete_avatar(
    current_user: CurrentUser, db: DBSession, avatar_service: AvatarServiceDep
) -> UserResponse:
    await avatar_service.remove(db, current_user)
    return users.user_response(current_user)


# ---------------------------------------------------------------------------
# Phone verification
# ---------------------------------------------------------------------------


def _phone_error(exc: Exception):
    if isinstance(exc, InvalidPhoneNumber):
        return api_error(status.HTTP_400_BAD_REQUEST, "INVALID_PHONE_NUMBER", str(exc))
    if isinstance(exc, PhoneNumberConflictError):
        return api_error(status.HTTP_409_CONFLICT, "PHONE_IN_USE", str(exc))
    if isinstance(exc, PhoneDeliveryError):
        return api_error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "SMS_DELIVERY_FAILED",
            "We could not send the verification code right now. Try again in a moment.",
        )
    if isinstance(exc, PhoneCodeAttemptsExceededError):
        return api_error(
            status.HTTP_429_TOO_MANY_REQUESTS, "PHONE_CODE_ATTEMPTS_EXCEEDED", str(exc)
        )
    if isinstance(exc, PhoneCodeInvalidError):
        return api_error(status.HTTP_400_BAD_REQUEST, "PHONE_CODE_INVALID", str(exc))
    if isinstance(exc, PhoneCodeExpiredError):
        return api_error(status.HTTP_400_BAD_REQUEST, "PHONE_CODE_EXPIRED", str(exc))
    return None


@router.post(
    "/me/phone",
    response_model=PhoneVerificationStatusResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def request_phone_verification(
    payload: RequestPhoneVerificationRequest,
    current_user: CurrentUser,
    db: DBSession,
    sms_sender: SmsSenderDep,
) -> PhoneVerificationStatusResponse:
    try:
        return await phone_verification.request_code(
            db,
            current_user,
            payload.phone_number,
            settings=get_settings(),
            sms_sender=sms_sender,
        )
    except (
        InvalidPhoneNumber,
        PhoneNumberConflictError,
        PhoneDeliveryError,
    ) as exc:
        error = _phone_error(exc)
        assert error is not None
        raise error from None


@router.post(
    "/me/phone/resend",
    response_model=PhoneVerificationStatusResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def resend_phone_verification(
    current_user: CurrentUser,
    db: DBSession,
    sms_sender: SmsSenderDep,
    payload: RequestPhoneVerificationRequest | None = None,
) -> PhoneVerificationStatusResponse:
    settings = get_settings()
    try:
        if (
            payload is not None
            and payload.phone_number
            and payload.phone_number != current_user.phone_number
        ):
            return await phone_verification.request_code(
                db, current_user, payload.phone_number, settings=settings, sms_sender=sms_sender
            )
        return await phone_verification.resend_code(
            db, current_user, settings=settings, sms_sender=sms_sender
        )
    except (InvalidPhoneNumber, PhoneNumberConflictError, PhoneDeliveryError) as exc:
        error = _phone_error(exc)
        assert error is not None
        raise error from None


@router.post("/me/phone/verify", response_model=PhoneVerificationStatusResponse)
async def verify_phone(
    payload: VerifyPhoneRequest, current_user: CurrentUser, db: DBSession
) -> PhoneVerificationStatusResponse:
    try:
        return await phone_verification.verify_code(
            db, current_user, payload.code, settings=get_settings()
        )
    except (
        PhoneCodeExpiredError,
        PhoneCodeInvalidError,
        PhoneCodeAttemptsExceededError,
    ) as exc:
        error = _phone_error(exc)
        assert error is not None
        raise error from None


@router.delete("/me/phone", status_code=status.HTTP_204_NO_CONTENT)
async def delete_phone_number(current_user: CurrentUser, db: DBSession) -> Response:
    await phone_verification.remove_phone(db, current_user)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Account deletion
# ---------------------------------------------------------------------------


@router.delete("/me", status_code=status.HTTP_204_NO_CONTENT)
async def delete_account(
    payload: DeleteAccountRequest,
    current_user: CurrentUser,
    db: DBSession,
    resource_policy: ResourcePolicyDep,
) -> Response:
    try:
        await users.delete_user_account(
            db,
            current_user,
            password=payload.password,
            confirm=payload.confirm,
            settings=get_settings(),
            resource_policy=resource_policy,
        )
    except AccountPurgeError:
        raise api_error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "ACCOUNT_PURGE_FAILED",
            "Your account could not be deleted right now. Nothing was changed; try again.",
        ) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@user_alias_router.get("/profile", response_model=UserResponse)
async def get_profile_alias(current_user: CurrentUser) -> UserResponse:
    """Compatibility alias for the old dashboard profile path."""
    return users.user_response(current_user)
