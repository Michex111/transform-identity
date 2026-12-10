"""SMS sender factory (transport selected by settings).

Cached like the email factory; ``Settings.validate_settings`` already refuses a
``twilio`` backend that is missing credentials, so this branch can assume they
exist.
"""

from __future__ import annotations

from functools import lru_cache

from transform_identity.adapters.console_sms import ConsoleSmsSender
from transform_identity.config import get_settings
from transform_identity.ports import SmsPort


@lru_cache
def get_sms_sender() -> SmsPort:
    settings = get_settings()
    if settings.resolve_sms_backend() == "twilio":
        from transform_identity.adapters.twilio_sms import TwilioSmsSender

        assert settings.TWILIO_ACCOUNT_SID is not None
        assert settings.TWILIO_AUTH_TOKEN is not None
        assert settings.TWILIO_FROM_NUMBER is not None
        return TwilioSmsSender(
            account_sid=settings.TWILIO_ACCOUNT_SID,
            auth_token=settings.TWILIO_AUTH_TOKEN.get_secret_value(),
            from_number=settings.TWILIO_FROM_NUMBER,
            timeout_seconds=settings.SMS_HTTP_TIMEOUT_SECONDS,
        )

    return ConsoleSmsSender()


def reset_sms_sender_cache() -> None:
    get_sms_sender.cache_clear()
