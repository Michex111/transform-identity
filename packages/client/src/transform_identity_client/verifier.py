"""JWT access-token verification against the identity service's JWKS."""

from __future__ import annotations

from collections.abc import Iterable

import jwt

from .config import IdentityConfig
from .errors import InvalidTokenError
from .jwks import JWKSCache
from .models import Principal
from .scopes import normalize_scopes, scopes_from_claim

#: Asymmetric algorithms only. ``none`` and the ``HS*`` family are rejected
#: outright so a leaked JWKS cannot be repurposed as a symmetric secret.
ALLOWED_ALGORITHMS: frozenset[str] = frozenset(
    {
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "ES256",
        "ES384",
        "ES512",
        "EdDSA",
    }
)

_VERIFICATION_MESSAGES: tuple[tuple[type[jwt.PyJWTError], str], ...] = (
    (jwt.ExpiredSignatureError, "token has expired"),
    (jwt.ImmatureSignatureError, "token is not yet valid"),
    (jwt.InvalidAudienceError, "token audience is not allowed"),
    (jwt.InvalidIssuerError, "token issuer is not trusted"),
    (jwt.InvalidSignatureError, "token signature is invalid"),
    (jwt.MissingRequiredClaimError, "token is missing a required claim"),
)


class TokenVerifier:
    """Verifies access tokens and turns their claims into a :class:`Principal`.

    No network I/O happens in the constructor. Verification only contacts the
    JWKS endpoint when the cache is empty, stale, or missing an unknown ``kid``.
    """

    def __init__(
        self,
        config: IdentityConfig,
        jwks_cache: JWKSCache | None = None,
    ) -> None:
        self.config = config
        self.jwks_cache = jwks_cache if jwks_cache is not None else JWKSCache(config)

    async def verify(
        self,
        token: str,
        *,
        audience: str | Iterable[str] | None = None,
        required_scopes: Iterable[str] = (),
    ) -> Principal:
        """Verify ``token`` and return the caller it represents.

        Raises :class:`InvalidTokenError` on any failure: malformed token,
        unsupported algorithm, unknown key, bad signature, wrong issuer or
        audience, expired/early token, wrong token type, non-numeric subject, or
        missing required scope.
        """
        if not isinstance(token, str) or not token.strip():
            raise InvalidTokenError("missing token")
        token = token.strip()

        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidTokenError("token is malformed") from exc

        algorithm = header.get("alg")
        if not isinstance(algorithm, str) or algorithm not in ALLOWED_ALGORITHMS:
            raise InvalidTokenError("token uses an unsupported signing algorithm")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise InvalidTokenError("token is missing a key id")

        expected_audience = self._expected_audience(audience)
        key = await self.jwks_cache.get_key(kid)

        try:
            claims = jwt.decode(
                token,
                key.key,
                algorithms=[algorithm],
                audience=expected_audience,
                issuer=self.config.issuer,
                leeway=self.config.clock_skew_seconds,
                options={
                    "require": ["exp", "iat", "sub", "iss", "aud"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_aud": True,
                    "verify_iss": True,
                    # The contract's subject is a numeric string; parse it
                    # ourselves so a JSON integer is accepted too.
                    "verify_sub": False,
                },
            )
        except jwt.PyJWTError as exc:
            raise InvalidTokenError(_message_for(exc)) from exc

        if claims.get("token_use") != "access":
            raise InvalidTokenError("token is not an access token")

        subject = _parse_subject(claims.get("sub"))
        scopes = scopes_from_claim(claims.get("scope"))

        missing = _missing_scopes(scopes, required_scopes)
        if missing:
            raise InvalidTokenError(
                f"token is missing required scope(s): {', '.join(sorted(missing))}"
            )

        return Principal(
            id=subject,
            username=_optional_str(claims.get("username")),
            email=_optional_str(claims.get("email")),
            email_verified=claims.get("email_verified") is True,
            scopes=scopes,
            client_id=_optional_str(claims.get("client_id")),
            method="jwt",
            raw_claims=dict(claims),
        )

    def _expected_audience(self, audience: str | Iterable[str] | None) -> list[str]:
        if audience is None:
            if not self.config.audiences:
                raise InvalidTokenError("no audience is configured")
            return list(self.config.audiences)
        if isinstance(audience, str):
            return [audience]
        expected = [value for value in audience if value]
        if not expected:
            raise InvalidTokenError("no audience is configured")
        return expected


def _message_for(exc: jwt.PyJWTError) -> str:
    for error_type, message in _VERIFICATION_MESSAGES:
        if isinstance(exc, error_type):
            return message
    return "token verification failed"


def _parse_subject(raw: object) -> int:
    if isinstance(raw, bool) or not isinstance(raw, (str, int)):
        raise InvalidTokenError("token subject is invalid")
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise InvalidTokenError("token subject is invalid") from None


def _missing_scopes(granted: frozenset[str], required: Iterable[str]) -> set[str]:
    if isinstance(required, str):
        requested = set(normalize_scopes(required))
    else:
        requested = {scope for scope in required if scope}
    return requested - granted


def _optional_str(value: object) -> str | None:
    return value if isinstance(value, str) else None
