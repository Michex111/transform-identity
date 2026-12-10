# Transform-api integration guide

This is the exact contract the `transform-api` rewire follows.

## Dependency

Add the client library to `transform-api` (`pyproject.toml`):

```toml
"transform-identity-client @ git+https://github.com/Michex111/transform-identity.git@<tag-or-sha>#subdirectory=packages/client"
```

Pin a tag or commit; never track a moving branch in production.

## Settings

Add:

```text
IDENTITY_ISSUER=https://identity.example
IDENTITY_AUDIENCES=["transform-api","transform-mcp"]
IDENTITY_JWKS_URL=https://identity.example/.well-known/jwks.json
IDENTITY_INTROSPECTION_URL=https://identity.example/oauth/introspect
IDENTITY_INTROSPECTION_CLIENT_ID=transform-api
IDENTITY_INTROSPECTION_CLIENT_SECRET=...
GATEWAY_SHARED_SECRET=...
INTERNAL_TOKEN=...
TRANSFORM_INTERNAL_BASE_URL=http://localhost:8000
LEGACY_HS256_SECRET=...   # optional, cutover only
```

Remove: `SECRET_KEY` JWT use, `ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES`,
`REFRESH_TOKEN_EXPIRE_DAYS`, email/SMS settings, verification/reset TTLs, and the
`/api/users` rate-limit path list.

## Auth dependency

`src/presentation/api/dependencies/auth_dependencies.py` returns a `Principal` (from the client
library) with `.id`, not an ORM `UserModel`. Only `.id` is used outside the users router, so this
is a drop-in for the 189 `current_user.id` call sites.

Order of resolution:

1. `gateway_principal(request, GATEWAY_SHARED_SECRET)` — if present, use it.
2. `TokenVerifier.verify(bearer)` — local JWKS.
3. `LEGACY_HS256_SECRET` — optional, only while cutover is in progress.
4. Otherwise 401.

Publish telemetry attribution into `request.state` exactly as before:
`STATE_ACCOUNT_ID = principal.id`, `STATE_API_KEY_ID = principal.raw_claims.get("key_id")`.
`RequestOrigin` returns `JobOrigin.API` for `method == "api_key"`, otherwise `WEB`.

## Removed files

- `src/presentation/api/routers/v1/users.py`
- `src/presentation/api/routers/v1/api_keys.py`
- `src/application/services/developer/api_key_service.py`
- `src/application/services/users/profile.py`
- `src/infrastructure/adapters/repository/sql_api_key_repo.py`
- `src/infrastructure/database/models/api_key.py`
- `src/infrastructure/auth/jwt_provider.py`
- `src/domain/security/enitities/{api_key,email_verification,one_time_token,password_reset,phone_verification,agent_grant}.py`
- `src/domain/security/value_object/agent_scope.py`
- `src/application/ports/{email_port,sms_port}.py`
- `src/infrastructure/adapters/{email,sms}/**`
- `src/application/services/notifications/{email_templates,sms_templates}.py`
- `src/presentation/schemas/{auth,api_keys}.py`
- `src/infrastructure/adapters/security/mcp_oauth_provider.py`
- MCP OAuth client/grant/code/token models and their repository methods
- `GET/POST /api/v1/mcp/authorize`, connected-apps endpoints, MCP authorization-server metadata

## Kept / adapted

- `MCPAccessService`: keep scope resolution and tool authorization; source the grant from
  identity introspection and the folder binding from the local table.
- `presentation/mcp/server.py`: build `MCPServer` with a `token_verifier` that calls identity
  introspection; do not supply `auth_server_provider`. Protected-resource metadata advertises
  identity as the authorization server.
- `presentation/mcp/dependencies.py`: `open_mcp_scope` loads `mcp_grant_folder_scope` by
  `grant_id` instead of `mcp_agent_grants`.
- `sql_user_file_repo.py`: replace `SELECT users.id ... FOR UPDATE` with a row lock on the
  transform-owned `user_quota` table.
- `api/middleware/rate_limit.py`: remove `/api/users/*` auth paths; key JWT traffic by subject
  hash and API-key traffic by `X-Auth-Key-Id` (or `X-API-Key` when behind a gateway that has not
  injected it yet).
- `api/middleware/api_telemetry.py`: read account/key attribution from `request.state` written by
  the new auth dependency; no behavior change.

## New files

- `src/infrastructure/auth/identity.py`: client config/verifier/introspection wiring.
- `src/presentation/api/routers/v1/internal.py`: internal token-protected endpoints:
  - `POST /internal/accounts/{user_id}/purge`
  - `GET /internal/mcp/folders`
  - `PUT /internal/mcp/grants/{grant_id}/folder-scope`
  - `DELETE /internal/mcp/grants/{grant_id}`
- `src/application/services/accounts/purge_service.py`: current `_owned_row_deletes` minus
  `APIKeyModel`, plus `user_settings`, `user_quota`, and `mcp_grant_folder_scope`.
- `src/domain/mcp/value_object/folder_scope.py`: move of `agent_access_scope.py`.
- `src/infrastructure/database/models/{user_settings,user_quota,mcp_grant_folder_scope}.py`.
- Migrations `0029_user_settings`, `0030_user_quota`, `0031_mcp_grant_folder_scope`,
  `0032_release_auth_tables` (no destructive drop).

## Account deletion

Identity calls transform's purge endpoint before deleting the user row. The purge is idempotent
and deletes only transform-owned rows. If it fails, identity returns `503 ACCOUNT_PURGE_FAILED`
and leaves the account intact for a retry. Blob deletion stays with the cleanup worker.

## MCP token flow

1. Client discovers identity as the authorization server from transform's protected-resource
   metadata.
2. Identity issues an access token with `aud=transform-mcp`, `scope`, `client_id`, `sub`, and a
   `grant_id` claim.
3. Transform verifies the signature locally (JWKS) and introspects to get current grant status and
   scopes (30 s cache).
4. Transform loads `mcp_grant_folder_scope` by `grant_id` and enforces it in the toolbox.
5. Pause/revoke invalidates the introspection cache; a revoked grant is denied within ~30 s.

## Rollback

Keep the previous image and `LEGACY_HS256_SECRET`; route auth paths back to transform and disable
the identity client if the cutover fails. Never drop identity tables while transform rows still
reference `users.id`.
