"""Console SMS transport for local development and tests."""

from __future__ import annotations

import logging

from transform_identity.ports import SmsMessage

logger = logging.getLogger(__name__)


class ConsoleSmsSender:
    async def send(self, message: SmsMessage) -> None:
        logger.info("sms to=%s body=%s", message.to, message.body)
