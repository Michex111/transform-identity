"""Email sender factory (transport selected by settings).

``get_email_sender`` is cached so the transport is built once per process. The
backend is resolved through ``Settings.resolve_email_backend`` so the ``auto``
precedence (Resend > SMTP > console) lives in exactly one place. Tests that
want a different transport override the FastAPI dependency instead.
"""

from __future__ import annotations

from functools import lru_cache

from transform_identity.adapters.console_email import ConsoleEmailSender
from transform_identity.config import get_settings
from transform_identity.ports import EmailPort


@lru_cache
def get_email_sender() -> EmailPort:
    settings = get_settings()
    backend = settings.resolve_email_backend()

    if backend == "resend":
        from transform_identity.adapters.resend_email import ResendEmailSender

        assert settings.RESEND_API_KEY is not None  # guaranteed by validate_settings
        return ResendEmailSender(
            api_key=settings.RESEND_API_KEY.get_secret_value(),
            from_address=settings.EMAIL_FROM_ADDRESS,
            from_name=settings.EMAIL_FROM_NAME,
            reply_to=settings.EMAIL_REPLY_TO,
            api_url=settings.RESEND_API_URL,
            timeout_seconds=settings.EMAIL_HTTP_TIMEOUT_SECONDS,
        )

    if backend == "smtp" and settings.SMTP_HOST:
        from transform_identity.adapters.smtp_email import SMTPEmailSender

        return SMTPEmailSender(
            host=settings.SMTP_HOST,
            port=settings.SMTP_PORT,
            username=settings.SMTP_USERNAME,
            password=(
                settings.SMTP_PASSWORD.get_secret_value() if settings.SMTP_PASSWORD else None
            ),
            from_address=settings.EMAIL_FROM_ADDRESS,
            from_name=settings.EMAIL_FROM_NAME,
            reply_to=settings.EMAIL_REPLY_TO,
            use_starttls=settings.SMTP_STARTTLS,
            timeout_seconds=settings.EMAIL_HTTP_TIMEOUT_SECONDS,
        )

    return ConsoleEmailSender()


def reset_email_sender_cache() -> None:
    get_email_sender.cache_clear()
