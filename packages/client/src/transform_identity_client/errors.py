"""Exceptions raised by the identity client."""

from __future__ import annotations


class InvalidTokenError(Exception):
    """A credential could not be verified or is not usable by this service.

    Raised for malformed or expired tokens, unknown signing keys, failed
    introspection, and untrusted gateway assertions. Messages describe the
    failure only; they never contain the credential itself.
    """

    def __init__(self, message: str = "invalid token", *, code: str = "invalid_token") -> None:
        super().__init__(message)
        self.code = code
