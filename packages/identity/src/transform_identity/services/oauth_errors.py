"""RFC 6749 protocol errors.

Kept separate from :mod:`services.errors` because OAuth endpoints do not use the
product's ``{"detail": ...}`` envelope; they must emit ``{"error": ...}``.
"""

from __future__ import annotations


class OAuthError(Exception):
    """A protocol error carrying the RFC 6749 ``error`` shape.

    ``redirect_uri`` is set only when the redirect target has already been
    validated against the client registration; the authorize endpoint redirects
    the error back to the client in that case instead of rendering JSON.
    """

    def __init__(
        self,
        error: str,
        description: str | None = None,
        *,
        status_code: int = 400,
        redirect_uri: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(description or error)
        self.error = error
        self.description = description
        self.status_code = status_code
        self.redirect_uri = redirect_uri
        self.headers = headers or {}
