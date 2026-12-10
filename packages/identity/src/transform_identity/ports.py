"""Email/SMS ports and message DTOs."""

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
