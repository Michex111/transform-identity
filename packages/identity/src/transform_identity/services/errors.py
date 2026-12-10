"""Service-layer errors shared by auth and OIDC."""


class ServiceError(Exception):
    pass


class ConflictError(ServiceError):
    pass


class NotFoundError(ServiceError):
    pass


class InvalidCredentialsError(ServiceError):
    pass


class AccountInactiveError(ServiceError):
    pass


class EmailNotVerifiedError(ServiceError):
    def __init__(self, email: str) -> None:
        super().__init__("email not verified")
        self.email = email


# ---------------------------------------------------------------------------
# Account lifecycle
# ---------------------------------------------------------------------------


class InvalidConfirmationError(ServiceError):
    """The explicit ``confirm`` word for account deletion did not match."""


class InvalidPasswordError(ServiceError):
    """A re-authentication check (change password, account deletion) failed."""


class AccountPurgeError(ServiceError):
    """The resource service refused or could not complete the account purge."""


# ---------------------------------------------------------------------------
# Phone verification
# ---------------------------------------------------------------------------


class PhoneNumberConflictError(ServiceError):
    """The number is already linked to a different account."""


class PhoneDeliveryError(ServiceError):
    """The SMS transport could not deliver the verification code."""


class PhoneCodeExpiredError(ServiceError):
    """No usable code is outstanding (missing or past its expiry)."""


class PhoneCodeInvalidError(ServiceError):
    """The submitted code did not match the outstanding one."""


class PhoneCodeAttemptsExceededError(ServiceError):
    """The outstanding code has spent its guess budget."""


