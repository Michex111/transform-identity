"""Log-only SMS transport for local development and tests."""

from __future__ import annotations

import logging

from transform_identity.ports import SmsMessage

logger = logging.getLogger("transform_identity.sms")


class ConsoleSmsSender:
    def __init__(self, log: logging.Logger | None = None) -> None:
        self._logger = log or logger

    async def send(self, message: SmsMessage) -> None:
        # WARNING for the same reason the console email adapter uses it: the
        # code is otherwise invisible in a production-level log stream.
        self._logger.warning(
            "SMS NOT SENT (console transport) - to=%s\n%s", message.to, message.body
        )
