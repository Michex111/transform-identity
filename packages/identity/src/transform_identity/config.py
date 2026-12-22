"""Service configuration and startup validation."""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

_SUPPORTED_ENVIRONMENTS = frozenset({"development", "production"})
_ASYMMETRIC_ALGORITHMS = frozenset({"RS256", "RS384", "ES256", "ES384"})
_SUPPORTED_EMAIL_BACKENDS = frozenset({"auto", "console", "smtp", "resend"})
_SUPPORTED_SMS_BACKENDS = frozenset({"auto", "console", "twilio"})


@dataclass(frozen=True)
class SigningKey:
    kid: str
    alg: str
    private_key_pem: str
    active: bool = False


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    ENVIRONMENT: str = "development"
    APP_BASE_URL: str = "http://localhost:5173"
    #: Other apps that show their own sign-up and reset pages, by name: emails they ask for link
    #: to their address instead of APP_BASE_URL. A JSON object, e.g.
    #: ``{"deploy": "https://deploy.example.com"}``. Only these addresses are ever used.
    APP_LINK_URLS: dict[str, str] = Field(default_factory=dict)
    # The public origin that appears in ``iss`` and in discovery. Left blank it
    # resolves from ``RENDER_EXTERNAL_URL`` (injected by Render) and otherwise
    # falls back to the development port. Resolving it automatically matters on
    # a first deploy: the hostname is not knowable before the service exists,
    # and a mismatch between ``iss`` and the URL clients use to verify would
    # make every token unverifiable.
    IDENTITY_ISSUER: str = ""
    IDENTITY_AUDIENCES: list[str] = Field(default_factory=lambda: ["transform-api"])

    DATABASE_URL: SecretStr = SecretStr("sqlite+aiosqlite:///./transform_identity.db")
    REDIS_URL: SecretStr | None = None

    JWT_KEYS: SecretStr | None = None
    JWT_KEYS_FILE: str | None = None
    ACCESS_TOKEN_TTL_SECONDS: int = 300
    ID_TOKEN_TTL_SECONDS: int = 300
    REFRESH_TOKEN_TTL_DAYS: int = 30
    JWT_CLOCK_SKEW_SECONDS: int = 30

    API_KEY_PREFIX: str = "tr"
    API_KEY_CACHE_TTL_SECONDS: int = 60
    API_KEY_NEGATIVE_CACHE_TTL_SECONDS: int = 5
    API_KEY_LAST_USED_REFRESH_SECONDS: int = 300

    INTROSPECTION_CLIENT_ID: str = "gateway"
    INTROSPECTION_CLIENT_SECRET: SecretStr = SecretStr("change-me")
    GATEWAY_SHARED_SECRET: SecretStr | None = None
    INTERNAL_TOKEN: SecretStr | None = None
    TRANSFORM_INTERNAL_BASE_URL: str = "http://localhost:8000"

    EMAIL_BACKEND: str = "auto"
    EMAIL_FROM_ADDRESS: str = "no-reply@example.com"
    EMAIL_FROM_NAME: str = "Transform"
    EMAIL_REPLY_TO: str | None = None
    RESEND_API_KEY: SecretStr | None = None
    RESEND_API_URL: str = "https://api.resend.com/emails"
    EMAIL_HTTP_TIMEOUT_SECONDS: int = 15
    SMTP_HOST: str | None = None
    SMTP_PORT: int = 587
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: SecretStr | None = None
    SMTP_STARTTLS: bool = True

    EMAIL_VERIFICATION_REQUIRED: bool = True
    EMAIL_VERIFICATION_TTL_HOURS: int = 24
    EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS: int = 60
    PASSWORD_RESET_TTL_MINUTES: int = 60
    PASSWORD_RESET_RESEND_COOLDOWN_SECONDS: int = 60

    SMS_BACKEND: str = "auto"
    TWILIO_ACCOUNT_SID: str | None = None
    TWILIO_AUTH_TOKEN: SecretStr | None = None
    TWILIO_FROM_NUMBER: str | None = None
    SMS_HTTP_TIMEOUT_SECONDS: int = 15
    PHONE_VERIFICATION_TTL_MINUTES: int = 10
    PHONE_VERIFICATION_RESEND_COOLDOWN_SECONDS: int = 60
    PHONE_VERIFICATION_MAX_ATTEMPTS: int = 5

    ALLOWED_ORIGINS: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])
    SESSION_COOKIE_NAME: str = "__Host-identity_session"
    SESSION_TTL_HOURS: int = 12
    SESSION_SECRET: SecretStr = SecretStr("dev-session-secret-change-me")
    PHONE_CODE_SECRET: SecretStr = SecretStr("dev-phone-code-secret-change-me")

    RUN_MIGRATIONS: bool = True
    LOG_LEVEL: str = "INFO"

    @field_validator("IDENTITY_AUDIENCES", "ALLOWED_ORIGINS", mode="before")
    @classmethod
    def _split_comma_list(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip().startswith("["):
            return [part.strip() for part in value.split(",") if part.strip()]
        return value

    def model_post_init(self, __context: object) -> None:
        if not self.IDENTITY_ISSUER.strip():
            render_url = (os.environ.get("RENDER_EXTERNAL_URL") or "").strip()
            object.__setattr__(
                self, "IDENTITY_ISSUER", (render_url or "http://localhost:8100").rstrip("/")
            )
        # A browser drops a ``__Host-`` cookie that is not ``Secure``, and the cookie is only Secure
        # over https. Keeping the prefix on a plain-http install makes sign-in loop back to itself.
        if not self.IDENTITY_ISSUER.startswith("https://"):
            object.__setattr__(
                self, "SESSION_COOKIE_NAME", self.SESSION_COOKIE_NAME.removeprefix("__Host-")
            )

    def app_base_url_for(self, app: str | None) -> str:
        """Where an email's link should open. An unknown name gets the default."""
        return self.APP_LINK_URLS.get(app or "", self.APP_BASE_URL)

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"

    def resolve_email_backend(self) -> Literal["console", "smtp", "resend"]:
        configured = self.EMAIL_BACKEND.strip().lower()
        if configured != "auto":
            return configured  # type: ignore[return-value]
        if self.RESEND_API_KEY and self.RESEND_API_KEY.get_secret_value().strip():
            return "resend"
        if self.SMTP_HOST:
            return "smtp"
        return "console"

    def resolve_sms_backend(self) -> Literal["console", "twilio"]:
        configured = self.SMS_BACKEND.strip().lower()
        if configured != "auto":
            return configured  # type: ignore[return-value]
        if (
            self.TWILIO_ACCOUNT_SID
            and self.TWILIO_AUTH_TOKEN
            and self.TWILIO_AUTH_TOKEN.get_secret_value().strip()
            and self.TWILIO_FROM_NUMBER
        ):
            return "twilio"
        return "console"

    @property
    def email_verification_is_enforced(self) -> bool:
        return self.EMAIL_VERIFICATION_REQUIRED and self.resolve_email_backend() != "console"

    def load_signing_keys(self) -> list[SigningKey]:
        payload: Any | None = None
        if self.JWT_KEYS_FILE:
            payload = json.loads(Path(self.JWT_KEYS_FILE).read_text(encoding="utf-8"))
        elif self.JWT_KEYS:
            payload = json.loads(self.JWT_KEYS.get_secret_value())
        if payload is None:
            if self.is_production:
                raise RuntimeError("JWT_KEYS or JWT_KEYS_FILE is required in production.")
            logger.warning(
                "No JWT signing keys configured; generating an ephemeral development key. "
                "Tokens will not survive a restart."
            )
            return [
                SigningKey(
                    kid="dev-ephemeral",
                    alg="RS256",
                    private_key_pem=_generate_dev_key(),
                    active=True,
                )
            ]
        if not isinstance(payload, list) or not payload:
            raise RuntimeError("JWT_KEYS must be a non-empty JSON list.")

        keys: list[SigningKey] = []
        for raw in payload:
            if not isinstance(raw, dict):
                raise RuntimeError("Each JWT key must be a JSON object.")
            kid = str(raw.get("kid", "")).strip()
            alg = str(raw.get("alg", "")).strip()
            pem = raw.get("private_key_pem")
            if not kid or not alg or not isinstance(pem, str) or not pem.strip():
                raise RuntimeError("Each JWT key requires kid, alg and private_key_pem.")
            if alg not in _ASYMMETRIC_ALGORITHMS:
                raise RuntimeError(
                    f"Unsupported JWT algorithm {alg!r}; use an asymmetric algorithm."
                )
            if not self.is_production and "BEGIN" not in pem:
                raise RuntimeError(f"JWT key {kid!r} does not contain a PEM private key.")
            keys.append(
                SigningKey(kid=kid, alg=alg, private_key_pem=pem, active=bool(raw.get("active")))
            )

        active = [key for key in keys if key.active]
        if len(active) != 1:
            raise RuntimeError("Exactly one JWT key must be marked active.")
        return keys

    def validate_settings(self) -> None:
        if self.ENVIRONMENT not in _SUPPORTED_ENVIRONMENTS:
            raise RuntimeError(
                f"Unsupported ENVIRONMENT {self.ENVIRONMENT!r}; expected "
                f"{sorted(_SUPPORTED_ENVIRONMENTS)}."
            )
        if self.EMAIL_BACKEND.strip().lower() not in _SUPPORTED_EMAIL_BACKENDS:
            raise RuntimeError(f"Unsupported EMAIL_BACKEND {self.EMAIL_BACKEND!r}.")
        if self.SMS_BACKEND.strip().lower() not in _SUPPORTED_SMS_BACKENDS:
            raise RuntimeError(f"Unsupported SMS_BACKEND {self.SMS_BACKEND!r}.")
        if self.resolve_email_backend() == "resend" and not self.RESEND_API_KEY:
            raise RuntimeError("EMAIL_BACKEND=resend requires RESEND_API_KEY.")
        if self.resolve_email_backend() == "smtp" and not self.SMTP_HOST:
            raise RuntimeError("EMAIL_BACKEND=smtp requires SMTP_HOST.")
        if self.resolve_sms_backend() == "twilio" and not (
            self.TWILIO_ACCOUNT_SID and self.TWILIO_AUTH_TOKEN and self.TWILIO_FROM_NUMBER
        ):
            raise RuntimeError("SMS_BACKEND=twilio requires SID, token and from number.")
        for name, value in (
            ("ACCESS_TOKEN_TTL_SECONDS", self.ACCESS_TOKEN_TTL_SECONDS),
            ("ID_TOKEN_TTL_SECONDS", self.ID_TOKEN_TTL_SECONDS),
            ("REFRESH_TOKEN_TTL_DAYS", self.REFRESH_TOKEN_TTL_DAYS),
            ("EMAIL_VERIFICATION_TTL_HOURS", self.EMAIL_VERIFICATION_TTL_HOURS),
            ("PASSWORD_RESET_TTL_MINUTES", self.PASSWORD_RESET_TTL_MINUTES),
            ("PHONE_VERIFICATION_TTL_MINUTES", self.PHONE_VERIFICATION_TTL_MINUTES),
            ("PHONE_VERIFICATION_MAX_ATTEMPTS", self.PHONE_VERIFICATION_MAX_ATTEMPTS),
        ):
            if value <= 0:
                raise RuntimeError(f"{name} must be positive.")
        if self.is_production:
            if "*" in self.ALLOWED_ORIGINS:
                raise RuntimeError("Wildcard CORS origins are not allowed in production.")
            if not self.IDENTITY_ISSUER.startswith("https://"):
                raise RuntimeError("IDENTITY_ISSUER must be https in production.")
            if self.GATEWAY_SHARED_SECRET is None:
                raise RuntimeError("GATEWAY_SHARED_SECRET is required in production.")
            if self.INTERNAL_TOKEN is None:
                raise RuntimeError("INTERNAL_TOKEN is required in production.")
            if self.INTROSPECTION_CLIENT_SECRET.get_secret_value() == "change-me":
                raise RuntimeError("Set INTROSPECTION_CLIENT_SECRET in production.")
            if self.SESSION_SECRET.get_secret_value().startswith("dev-"):
                raise RuntimeError("Set SESSION_SECRET in production.")
            if self.PHONE_CODE_SECRET.get_secret_value().startswith("dev-"):
                raise RuntimeError("Set PHONE_CODE_SECRET in production.")
        self.load_signing_keys()


def _generate_dev_key() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
