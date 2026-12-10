"""Resend email transport (https://resend.com).

A single HTTP POST rather than the SDK: one JSON request does not justify the
supply-chain and upgrade surface. A non-2xx response is where Resend explains
the cause (unverified domain, bad key, rate limit), so the status and body are
surfaced — but never the API key.
"""

from __future__ import annotations

import logging

import httpx

from transform_identity.ports import EmailMessage

logger = logging.getLogger("transform_identity.email")


class ResendEmailSender:
    def __init__(
        self,
        *,
        api_key: str,
        from_address: str,
        from_name: str = "",
        reply_to: str | None = None,
        api_url: str = "https://api.resend.com/emails",
        timeout_seconds: int = 15,
        client: httpx.AsyncClient | None = None,
        log: logging.Logger | None = None,
    ) -> None:
        self._api_key = api_key
        self._from_address = from_address
        self._from_name = from_name
        self._reply_to = reply_to
        self._api_url = api_url
        self._timeout = timeout_seconds
        self._client = client
        self._logger = log or logger

    @property
    def _from_header(self) -> str:
        if self._from_name:
            return f"{self._from_name} <{self._from_address}>"
        return self._from_address

    async def send(self, message: EmailMessage) -> None:
        payload: dict[str, object] = {
            "from": self._from_header,
            "to": [message.to],
            "subject": message.subject,
            "text": message.text,
        }
        if message.html:
            payload["html"] = message.html
        if self._reply_to:
            payload["reply_to"] = self._reply_to

        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }

        if self._client is not None:
            response = await self._client.post(self._api_url, json=payload, headers=headers)
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.post(self._api_url, json=payload, headers=headers)

        if response.status_code >= 400:
            detail = response.text[:500]
            raise RuntimeError(
                f"Resend rejected the email (HTTP {response.status_code}): {detail}"
            )

        self._logger.info("Email accepted by Resend for %s", message.to)
