"""Security-domain exceptions."""


class SecurityError(Exception):
    """Base class for security-domain failures."""


class InvalidPhoneNumber(SecurityError):
    """A phone number could not be normalised to E.164."""


class InvalidTokenError(SecurityError):
    """A JWT, one-time token, API key, or OAuth code is invalid or expired."""


class InvalidGrantError(SecurityError):
    """An OAuth grant cannot make the requested state transition."""


class InvalidClientError(SecurityError):
    """An OAuth client is unknown or failed authentication."""


class InvalidRequestError(SecurityError):
    """An OAuth request is structurally or semantically invalid."""
