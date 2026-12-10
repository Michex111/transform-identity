"""SMS sender factory (implementation owned by identity-auth)."""

from __future__ import annotations

from transform_identity.config import get_settings
from transform_identity.ports import SmsPort


def get_sms_sender() -> SmsPort:
    settings = get_settings()
    if settings.resolve_sms_backend() == "console":
        from transform_identity.adapters.console_sms import ConsoleSmsSender

        return ConsoleSmsSender()
    raise NotImplementedError("SMS transport not implemented yet")
