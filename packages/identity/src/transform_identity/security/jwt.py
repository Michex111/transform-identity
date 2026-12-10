"""Asymmetric JWT signing, verification, and JWKS publication."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, cast

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from transform_identity.config import SigningKey, get_settings
from transform_identity.security.exceptions import InvalidTokenError


@dataclass(frozen=True)
class IssuedJWT:
    token: str
    claims: dict[str, Any]


class JWTService:
    def __init__(
        self,
        *,
        keys: list[SigningKey],
        issuer: str,
        audiences: list[str],
        access_ttl_seconds: int,
        id_ttl_seconds: int,
        clock_skew_seconds: int,
        require_strong_keys: bool,
    ) -> None:
        self.issuer = issuer
        self.audiences = audiences
        self.access_ttl_seconds = access_ttl_seconds
        self.id_ttl_seconds = id_ttl_seconds
        self.clock_skew_seconds = clock_skew_seconds
        self._private: dict[str, Any] = {}
        self._algorithms: dict[str, str] = {}
        self._jwks: list[dict[str, Any]] = []

        active = [key for key in keys if key.active]
        if len(active) != 1:
            raise RuntimeError("Exactly one JWT signing key must be active.")
        self.active_kid = active[0].kid

        for key in keys:
            private = serialization.load_pem_private_key(
                key.private_key_pem.encode("utf-8"), password=None
            )
            if key.alg.startswith("RS") and not isinstance(private, rsa.RSAPrivateKey):
                raise RuntimeError(f"JWT key {key.kid!r} is not an RSA private key.")
            if key.alg.startswith("ES") and not isinstance(private, ec.EllipticCurvePrivateKey):
                raise RuntimeError(f"JWT key {key.kid!r} is not an EC private key.")
            if require_strong_keys and isinstance(private, rsa.RSAPrivateKey):
                if private.key_size < 2048:
                    raise RuntimeError(f"JWT key {key.kid!r} must be at least 2048 bits.")
            self._private[key.kid] = private
            self._algorithms[key.kid] = key.alg
            public = private.public_key()
            public_jwk = (
                json.loads(RSAAlgorithm.to_jwk(cast(rsa.RSAPublicKey, public)))
                if isinstance(private, rsa.RSAPrivateKey)
                else json.loads(ECAlgorithm.to_jwk(cast(ec.EllipticCurvePublicKey, public)))
            )
            public_jwk.update({"kid": key.kid, "use": "sig", "alg": key.alg})
            self._jwks.append(public_jwk)

    @classmethod
    def from_settings(cls) -> JWTService:
        settings = get_settings()
        return cls(
            keys=settings.load_signing_keys(),
            issuer=settings.IDENTITY_ISSUER,
            audiences=settings.IDENTITY_AUDIENCES,
            access_ttl_seconds=settings.ACCESS_TOKEN_TTL_SECONDS,
            id_ttl_seconds=settings.ID_TOKEN_TTL_SECONDS,
            clock_skew_seconds=settings.JWT_CLOCK_SKEW_SECONDS,
            require_strong_keys=settings.is_production,
        )

    def jwks(self) -> dict[str, Any]:
        return {"keys": list(self._jwks)}

    def _sign(self, claims: dict[str, Any]) -> str:
        return jwt.encode(
            claims,
            self._private[self.active_kid],
            algorithm=self._algorithms[self.active_kid],
            headers={"kid": self.active_kid},
        )

    def _base_claims(
        self, *, user_id: int, token_use: str, ttl: int, **extra: Any
    ) -> dict[str, Any]:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": str(user_id),
            "iat": now,
            "nbf": now,
            "exp": now + ttl,
            "jti": str(uuid.uuid4()),
            "token_use": token_use,
        }
        claims.update({key: value for key, value in extra.items() if value is not None})
        return claims

    def sign_access_token(
        self,
        *,
        user_id: int,
        username: str,
        email: str,
        email_verified: bool,
        scope: str,
        client_id: str,
        audience: str | None = None,
        token_version: int = 1,
        grant_id: str | None = None,
    ) -> IssuedJWT:
        claims = self._base_claims(
            user_id=user_id,
            token_use="access",
            ttl=self.access_ttl_seconds,
            aud=audience or self.audiences[0],
            scope=scope,
            client_id=client_id,
            username=username,
            email=email,
            email_verified=email_verified,
            tv=token_version,
            grant_id=grant_id,
        )
        return IssuedJWT(token=self._sign(claims), claims=claims)

    def sign_id_token(
        self,
        *,
        user_id: int,
        username: str,
        email: str,
        email_verified: bool,
        client_id: str,
        nonce: str | None = None,
        auth_time: int | None = None,
        scope: str = "openid profile email",
    ) -> IssuedJWT:
        claims = self._base_claims(
            user_id=user_id,
            token_use="id",
            ttl=self.id_ttl_seconds,
            aud=client_id,
            azp=client_id,
            auth_time=auth_time or int(time.time()),
            nonce=nonce,
            username=username,
            email=email,
            email_verified=email_verified,
            scope=scope,
        )
        return IssuedJWT(token=self._sign(claims), claims=claims)

    def decode(
        self,
        token: str,
        *,
        audience: str | list[str] | None = None,
        token_use: str | None = "access",
    ) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise InvalidTokenError("malformed token") from exc
        kid = header.get("kid")
        if not kid or kid not in self._private:
            raise InvalidTokenError("unknown signing key")
        try:
            claims = jwt.decode(
                token,
                self._private[kid].public_key(),
                algorithms=[self._algorithms[kid]],
                audience=audience or self.audiences,
                issuer=self.issuer,
                leeway=self.clock_skew_seconds,
                options={"require": ["exp", "iat", "sub"]},
            )
        except jwt.InvalidTokenError as exc:
            raise InvalidTokenError("invalid token") from exc
        if token_use is not None and claims.get("token_use") != token_use:
            raise InvalidTokenError("wrong token type")
        return claims


@lru_cache
def get_jwt_service() -> JWTService:
    return JWTService.from_settings()


def reset_jwt_cache() -> None:
    get_jwt_service.cache_clear()
