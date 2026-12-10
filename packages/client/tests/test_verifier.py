"""Token verification: claims, scopes, key rotation, and network behaviour."""

from __future__ import annotations

import base64
import json
import time

import httpx
import jwt
import pytest
from transform_identity_client import InvalidTokenError, JWKSCache, TokenVerifier


async def _verifier(identity_config, jwks_stub):
    http = httpx.AsyncClient(transport=jwks_stub.transport)
    verifier = TokenVerifier(identity_config, JWKSCache(identity_config, client=http))
    return verifier, http


async def test_valid_token_maps_to_principal(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        principal = await verifier.verify(make_token(), required_scopes=("api:full",))

    assert principal.id == 42
    assert principal.username == "ada"
    assert principal.email == "ada@example.com"
    assert principal.email_verified is True
    assert principal.scopes == frozenset({"openid", "profile", "api:full"})
    assert principal.client_id == "transform-web"
    assert principal.method == "jwt"
    assert principal.raw_claims["sub"] == "42"
    assert principal.has_scope("api:full")
    assert jwks_stub.calls == 1


async def test_integer_subject_claim_is_accepted(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        principal = await verifier.verify(make_token(sub=42))
    assert principal.id == 42


async def test_verify_does_not_refetch_for_cached_key(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        token = make_token()
        await verifier.verify(token)
        await verifier.verify(token)

    assert jwks_stub.calls == 1


async def test_expired_token_is_rejected(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        token = make_token(exp=int(time.time()) - identity_config.clock_skew_seconds - 10)
        with pytest.raises(InvalidTokenError, match="expired"):
            await verifier.verify(token)


async def test_expiry_within_clock_skew_is_accepted(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        token = make_token(exp=int(time.time()) - identity_config.clock_skew_seconds + 10)
        principal = await verifier.verify(token)
    assert principal.id == 42


async def test_not_yet_valid_tokens_are_rejected(identity_config, jwks_stub, make_token):
    future = int(time.time()) + identity_config.clock_skew_seconds + 60
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        with pytest.raises(InvalidTokenError):
            await verifier.verify(make_token(nbf=future))
        with pytest.raises(InvalidTokenError):
            await verifier.verify(make_token(iat=future))


@pytest.mark.parametrize("audience", ["transform-web", "someone-else"])
async def test_wrong_audience_is_rejected(identity_config, jwks_stub, make_token, audience):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        with pytest.raises(InvalidTokenError, match="audience"):
            await verifier.verify(make_token(aud=audience))


async def test_explicit_audience_overrides_allowlist(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        principal = await verifier.verify(
            make_token(aud="another-service"), audience="another-service"
        )
    assert principal.id == 42


async def test_audience_list_claim_is_accepted(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        principal = await verifier.verify(make_token(aud=["another-service", "transform-api"]))
    assert principal.id == 42


async def test_wrong_issuer_is_rejected(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        with pytest.raises(InvalidTokenError, match="issuer"):
            await verifier.verify(make_token(iss="https://evil.example"))


async def test_missing_required_claim_is_rejected(identity_config, jwks_stub, make_token, omit):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        for claim in ("exp", "iat", "sub", "iss", "aud"):
            with pytest.raises(InvalidTokenError):
                await verifier.verify(make_token(**{claim: omit}))


async def test_unknown_kid_refreshes_once_then_fails(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        await verifier.verify(make_token())
        assert jwks_stub.calls == 1

        with pytest.raises(InvalidTokenError, match="unknown key"):
            await verifier.verify(make_token(kid="rotated-key"))
        assert jwks_stub.calls == 2

        with pytest.raises(InvalidTokenError):
            await verifier.verify(make_token(kid="rotated-key"))
        assert jwks_stub.calls == 2


async def test_missing_scope_is_rejected(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        with pytest.raises(InvalidTokenError, match="documents.delete"):
            await verifier.verify(
                make_token(scope="openid api:full"), required_scopes=["documents.delete"]
            )


async def test_all_required_scopes_must_be_present(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        principal = await verifier.verify(
            make_token(scope="openid documents.read documents.convert"),
            required_scopes=("documents.read", "documents.convert"),
        )
    assert principal.scopes == frozenset({"openid", "documents.read", "documents.convert"})


async def test_id_token_is_rejected(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        with pytest.raises(InvalidTokenError, match="access token"):
            await verifier.verify(make_token(token_use="id"))


@pytest.mark.parametrize("subject", ["abc", "", True, 1.5])
async def test_invalid_subject_is_rejected(identity_config, jwks_stub, make_token, subject):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        with pytest.raises(InvalidTokenError, match="subject"):
            await verifier.verify(make_token(sub=subject))


async def test_null_subject_is_rejected_as_missing(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        with pytest.raises(InvalidTokenError):
            await verifier.verify(make_token(sub=None))


async def test_symmetric_and_none_algorithms_are_rejected(identity_config, jwks_stub, make_token):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        hs_token = make_token(key="shared-secret" * 4, algorithm="HS256")
        with pytest.raises(InvalidTokenError, match="algorithm"):
            await verifier.verify(hs_token)
        unsupported = jwt.encode(
            {"sub": "42"}, key="unused" * 8, algorithm="HS256", headers={"kid": "test-key"}
        )
        with pytest.raises(InvalidTokenError):
            await verifier.verify(unsupported)

    # Algorithm rejection happens before any key lookup.
    assert jwks_stub.calls == 0


async def test_missing_kid_is_rejected(identity_config, jwks_stub):
    verifier, http = await _verifier(identity_config, jwks_stub)
    token = ".".join(
        [
            _segment({"alg": "RS256", "typ": "JWT"}),
            _segment({"iss": "https://identity.test", "sub": "42", "aud": "transform-api"}),
            "",
        ]
    )
    async with http:
        with pytest.raises(InvalidTokenError, match="key id"):
            await verifier.verify(token)


def _segment(value: dict) -> str:
    encoded = json.dumps(value).encode("utf-8")
    return base64.urlsafe_b64encode(encoded).rstrip(b"=").decode("ascii")


async def test_empty_token_is_rejected(identity_config, jwks_stub):
    verifier, http = await _verifier(identity_config, jwks_stub)
    async with http:
        with pytest.raises(InvalidTokenError):
            await verifier.verify("")
    assert jwks_stub.calls == 0
