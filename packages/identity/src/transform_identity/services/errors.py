"""Service-layer errors shared by auth and OIDC.

Every application service raises a typed error from this module. The transport
layer may map them explicitly (HTML pages, OAuth protocol responses) or let the
default handler in ``main`` turn them into the compatibility JSON error shape.
"""

from __future__ import annotations

from typing import Any


class ServiceError(Exception):
    """Base class for expected application failures.

    ``status_code``/``code`` describe the default HTTP translation. The default
    pair is deliberately generic so an unexpected service error is never
    mistaken for a client error.
    """

    status_code: int = 500
    code: str = "SERVICE_ERROR"

    def __init__(
        self,
        message: str = "Internal service error",
        *,
        extra: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.extra = extra or {}
        self.headers = headers or {}


class ConflictError(ServiceError):
    status_code = 409
    code = "CONFLICT"


class NotFoundError(ServiceError):
    status_code = 404
    code = "NOT_FOUND"


class InvalidCredentialsError(ServiceError):
    status_code = 401
    code = "INVALID_CREDENTIALS"


class AccountInactiveError(ServiceError):
    status_code = 403
    code = "ACCOUNT_INACTIVE"


class EmailNotVerifiedError(ServiceError):
    status_code = 403
    code = "EMAIL_NOT_VERIFIED"

    def __init__(self, email: str) -> None:
        super().__init__("email not verified", extra={"email": email})
        self.email = email


# ---------------------------------------------------------------------------
# Account lifecycle
# ---------------------------------------------------------------------------


class InvalidConfirmationError(ServiceError):
    """The explicit ``confirm`` word for account deletion did not match."""

    status_code = 400
    code = "INVALID_CONFIRMATION"


class InvalidPasswordError(ServiceError):
    """A re-authentication check (change password, account deletion) failed."""

    status_code = 400
    code = "INVALID_PASSWORD"


class AccountPurgeError(ServiceError):
    """The resource service refused or could not complete the account purge."""

    status_code = 503
    code = "ACCOUNT_PURGE_FAILED"


# ---------------------------------------------------------------------------
# Phone verification
# ---------------------------------------------------------------------------


class PhoneNumberConflictError(ServiceError):
    """The number is already linked to a different account."""

    status_code = 409
    code = "PHONE_IN_USE"


class PhoneDeliveryError(ServiceError):
    """The SMS transport could not deliver the verification code."""

    status_code = 503
    code = "SMS_DELIVERY_FAILED"


class PhoneCodeExpiredError(ServiceError):
    """No usable code is outstanding (missing or past its expiry)."""

    status_code = 400
    code = "PHONE_CODE_EXPIRED"


class PhoneCodeInvalidError(ServiceError):
    """The submitted code did not match the outstanding one."""

    status_code = 400
    code = "PHONE_CODE_INVALID"


class PhoneCodeAttemptsExceededError(ServiceError):
    """The outstanding code has spent its guess budget."""

    status_code = 429
    code = "PHONE_CODE_ATTEMPTS_EXCEEDED"


# ---------------------------------------------------------------------------
# Connected apps / grants
# ---------------------------------------------------------------------------


class ConnectedAppNotFoundError(ServiceError):
    status_code = 404
    code = "NOT_FOUND"


class InvalidFolderScopeError(ServiceError):
    """Folder confinement was requested without naming a folder."""

    status_code = 422
    code = "INVALID_FOLDER_SCOPE"


class InvalidScopeError(ServiceError):
    status_code = 422
    code = "INVALID_SCOPE"


class UnknownClientError(ServiceError):
    """The grant points at a client that is no longer registered."""

    status_code = 409
    code = "INVALID_CLIENT"


class InvalidGrantStateError(ServiceError):
    status_code = 409
    code = "INVALID_STATE"


class GrantNotFoundError(ServiceError):
    status_code = 404
    code = "NOT_FOUND"


class InvalidGrantStatusError(ServiceError):
    status_code = 400
    code = "INVALID_STATUS"


class InvalidFolderSelectionError(ServiceError):
    """Hosted consent picked a folder the user does not own.

    Carries the folder list so the page can re-render without a second round
    trip. This is presented as HTML, so it deliberately has no HTTP metadata.
    """

    def __init__(self, message: str, *, folders: list[dict[str, Any]]) -> None:
        super().__init__(message)
        self.folders = folders


# ---------------------------------------------------------------------------
# Avatars
# ---------------------------------------------------------------------------


class AvatarTooLargeError(ServiceError):
    status_code = 413
    code = "AVATAR_TOO_LARGE"


class AvatarInvalidError(ServiceError):
    status_code = 400
    code = "AVATAR_INVALID"


