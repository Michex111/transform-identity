# transform-identity

Central identity, authentication, profile, API-key, and OAuth 2.1 / OpenID Connect monolith for
Transform projects.

## What lives here

- `packages/identity` — the FastAPI identity service.
  - User registration, login, refresh, profile, avatar, phone verification.
  - Email verification and password reset.
  - API-key lifecycle (prefix + hash + cache) and RFC 7662 introspection.
  - OIDC discovery, JWKS, authorization-code + PKCE, token, userinfo, revoke, register.
  - Generic OAuth grants for MCP clients; resource-specific folder policy stays in the resource
    service.
- `packages/client` — `transform-identity-client`, the installable library downstream FastAPI
  services use to verify access tokens through a cached JWKS, trust gateway-attested API-key
  headers, and call introspection when needed.

## Local development

```bash
uv sync
uv run pytest
uv run uvicorn transform_identity.main:app --reload --port 8100
```

The service reads configuration from the environment (see `.env.example`). A generated signing
key can be created with:

```bash
uv run python scripts/generate_keys.py
```

## Database

The service intentionally shares the existing Transform Postgres database. It owns `users`,
`api_keys`, and the `oauth_*` tables. The resource services own their domain tables and any
resource-specific grant metadata (for example `mcp_grant_folder_scope`).

Migrations adopt an existing database idempotently:

```bash
uv run alembic upgrade head
```

## Security notes

- Production requires asymmetric signing keys (RS256/ES256) and never accepts `none` or HS256.
- Only hashes of API keys, refresh tokens, and one-time tokens are stored.
- Access tokens are short-lived (5 minutes by default); refresh tokens rotate and reuse revokes
  the token family.
- The perimeter gateway is the only trusted writer of `X-Auth-*` headers. See
  `docs/architecture.md` and `docs/security-keys.md`.
