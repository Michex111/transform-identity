"""Signed hosted-login session cookie."""

from __future__ import annotations

from dataclasses import dataclass

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from transform_identity.config import get_settings


@dataclass(frozen=True)
class SessionData:
    user_id: int
    auth_time: int


class SessionSigner:
    SALT = "transform-identity-session"

    def __init__(self, secret: str, max_age_seconds: int) -> None:
        self._serializer = URLSafeTimedSerializer(secret, salt=self.SALT)
        self.max_age_seconds = max_age_seconds

    @classmethod
    def from_settings(cls) -> "SessionSigner":
        settings = get_settings()
        return cls(
            settings.SESSION_SECRET.get_secret_value(),
            settings.SESSION_TTL_HOURS * 3600,
        )

    def dumps(self, session: SessionData) -> str:
        return self._serializer.dumps({"sub": session.user_id, "auth_time": session.auth_time})

    def loads(self, value: str) -> SessionData | None:
        try:
            payload = self._serializer.loads(value, max_age=self.max_age_seconds)
        except (BadSignature, SignatureExpired):
            return None
        if not isinstance(payload, dict):
            return None
        try:
            return SessionData(user_id=int(payload["sub"]), auth_time=int(payload["auth_time"]))
        except (KeyError, TypeError, ValueError):
            return None
