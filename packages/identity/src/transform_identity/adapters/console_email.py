"""Log-only email transport for local development and tests.

"No delivery" is a log write, so it never raises: a local registration cannot
fail because a provider is unreachable. The full plain-text body (which
includes the verification/reset link) is logged so the whole sign-up -> verify
-> sign-in flow can be exercised without a provider account.
"""

from __future__ import annotations

import logging

from transform_identity.ports import EmailMessage

logger = logging.getLogger("transform_identity.email")


class ConsoleEmailSender:
    def __init__(self, log: logging.Logger | None = None) -> None:
        self._logger = log or logger

    async def send(self, message: EmailMessage) -> None:
        # WARNING, not INFO: this transport means real users are not receiving
        # real mail, and INFO is filtered out of a production log stream.
        self._logger.warning(
            "EMAIL NOT SENT (console transport) - to=%s subject=%r\n%s",
            message.to,
            message.subject,
            message.text,
        )
