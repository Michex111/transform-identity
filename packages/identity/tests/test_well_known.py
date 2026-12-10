"""Discovery metadata and JWKS shape."""

from __future__ import annotations

from httpx import AsyncClient


async def test_openid_configuration_shape(client: AsyncClient) -> None:
    response = await client.get("/.well-known/openid-configuration")
    assert response.status_code == 200
    body = response.json()

    assert body["issuer"] == "http://testserver"
    assert body["authorization_endpoint"] == "http://testserver/oauth/authorize"
    assert body["token_endpoint"] == "http://testserver/oauth/token"
    assert body["userinfo_endpoint"] == "http://testserver/oauth/userinfo"
    assert body["jwks_uri"] == "http://testserver/.well-known/jwks.json"
    assert body["introspection_endpoint"] == "http://testserver/oauth/introspect"
    assert body["revocation_endpoint"] == "http://testserver/oauth/revoke"
    assert body["registration_endpoint"] == "http://testserver/oauth/register"

    assert body["response_types_supported"] == ["code"]
    assert body["code_challenge_methods_supported"] == ["S256"]
    assert "authorization_code" in body["grant_types_supported"]
    assert "refresh_token" in body["grant_types_supported"]
    assert "client_credentials" in body["grant_types_supported"]
    assert "RS256" in body["id_token_signing_alg_values_supported"]
    assert "openid" in body["scopes_supported"]
    assert "none" in body["token_endpoint_auth_methods_supported"]


async def test_oauth_authorization_server_matches(client: AsyncClient) -> None:
    oidc = (await client.get("/.well-known/openid-configuration")).json()
    oauth = (await client.get("/.well-known/oauth-authorization-server")).json()

    for key in (
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "introspection_endpoint",
        "revocation_endpoint",
        "registration_endpoint",
        "scopes_supported",
        "grant_types_supported",
    ):
        assert oauth[key] == oidc[key]


async def test_jwks_is_public_only_and_cacheable(client: AsyncClient) -> None:
    response = await client.get("/.well-known/jwks.json")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "public, max-age=300"

    body = response.json()
    assert isinstance(body["keys"], list) and body["keys"]
    key = body["keys"][0]
    assert key["kid"] == "test-key"
    assert key["use"] == "sig"
    assert key["alg"] == "RS256"
    assert key["kty"] == "RSA"
    # A JWKS must never leak private key material.
    for private_member in ("d", "p", "q", "dp", "dq", "qi"):
        assert private_member not in key
