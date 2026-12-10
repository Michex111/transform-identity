"""Console email transport for local development and tests."""

from __future__ import annotations

import logging

from transform_identity.ports import EmailMessage

logger = logging.getLogger(__name__)


class ConsoleEmailSender:
    async def send(self, message: EmailMessage) -> None:
        logger.info("email to=%s subject=%s\n%s", message.to, message.subject, message.text)
