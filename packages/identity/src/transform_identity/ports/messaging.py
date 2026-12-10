"""Messaging ports and message DTOs.

The application services depend on these protocols, never on a concrete
transport. Swapping SMTP for Resend or Twilio for another provider is an adapter
change and does not touch the verification flows.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class EmailMessage:
    to: str
    subject: str
    text: str
    html: str | None = None


@dataclass(frozen=True)
class SmsMessage:
    to: str
    body: str


class EmailPort(Protocol):
    async def send(self, message: EmailMessage) -> None: ...


class SmsPort(Protocol):
    async def send(self, message: SmsMessage) -> None: ...
