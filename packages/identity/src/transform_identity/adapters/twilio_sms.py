"""Twilio SMS transport.

One form-encoded HTTP POST to the Messages resource rather than the ``twilio``
SDK. The credentials are never included in the exception text: an error may be
logged, and the auth token is not a diagnostic.
"""

from __future__ import annotations

import logging

import httpx

from transform_identity.ports import SmsMessage

logger = logging.getLogger("transform_identity.sms")

_TWILIO_API_BASE = "https://api.twilio.com/2010-04-01"


class TwilioSmsSender:
    def __init__(
        self,
        *,
        account_sid: str,
        auth_token: str,
        from_number: str,
        api_base: str = _TWILIO_API_BASE,
        timeout_seconds: int = 15,
        client: httpx.AsyncClient | None = None,
        log: logging.Logger | None = None,
    ) -> None:
        self._account_sid = account_sid
        self._auth_token = auth_token
        self._from_number = from_number
        self._api_base = api_base.rstrip("/")
        self._timeout = timeout_seconds
        self._client = client
        self._logger = log or logger

    @property
    def _messages_url(self) -> str:
        return f"{self._api_base}/Accounts/{self._account_sid}/Messages.json"

    async def send(self, message: SmsMessage) -> None:
        data = {"To": message.to, "From": self._from_number, "Body": message.body}
        auth = (self._account_sid, self._auth_token)

        if self._client is not None:
            response = await self._client.post(self._messages_url, data=data, auth=auth)
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.post(self._messages_url, data=data, auth=auth)

        if response.status_code >= 400:
            detail = response.text[:500]
            raise RuntimeError(
                f"Twilio rejected the SMS (HTTP {response.status_code}): {detail}"
            )

        self._logger.info("SMS accepted by Twilio for %s", message.to)
