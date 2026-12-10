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
