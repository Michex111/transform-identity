"""Email sender factory (implementation owned by identity-auth)."""

from __future__ import annotations

from transform_identity.config import get_settings
from transform_identity.ports import EmailPort


def get_email_sender() -> EmailPort:
    settings = get_settings()
    if settings.resolve_email_backend() == "console":
        from transform_identity.adapters.console_email import ConsoleEmailSender

        return ConsoleEmailSender()
    raise NotImplementedError("Email transport not implemented yet")
