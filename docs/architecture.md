# Architecture

## Components

```
client ──► Nginx ──► transform-identity ──► shared Postgres
                    └► transform-api     ──► shared Postgres / Redis / object storage
```

- **transform-identity** is the only writer of `users`, `api_keys`, and `oauth_*`.
- **transform-api** owns every domain table (jobs, files, folders, credits, subscriptions,
  workspaces) and the resource-specific half of MCP grants (`mcp_grant_folder_scope`).
- **Nginx** is the only trusted writer of gateway identity headers. It validates API keys
  through the identity introspection endpoint and passes JWTs through untouched.

## Authentication paths

1. **Browser/SPA** — `POST /api/users/token` (compatibility JSON login) or the hosted OIDC flow
   (`/login` → `/oauth/authorize` → `/oauth/token`). Both produce the same RS256 access token.
2. **Machine client** — client credentials or refresh token against `/oauth/token`.
3. **API key** — `X-API-Key` at the gateway; identity returns the owner, key id, scopes, expiry,
   and per-key rate limit. The gateway injects `X-Auth-*`; downstream trusts it only with the
   shared secret.
4. **MCP agent** — OAuth 2.1 authorization code + PKCE. The grant is generic (user, client,
   scopes, resource); folder/history policy is stored by transform and enforced there.

## Trust boundaries

- Access tokens are short-lived (5 minutes). Downstream verifies them locally through JWKS and
  never calls identity during a live request.
- Refresh tokens are opaque and rotating. Reuse revokes the family.
- The gateway strips inbound `X-Auth-*` / `X-Gateway-*`; a direct client cannot forge identity.
- Internal endpoints (`/internal/...`) require `INTERNAL_TOKEN` and are not routed publicly.
- Identity never trusts a client-supplied user id; all user identity comes from a verified token,
  a verified API key, or a verified session cookie.

## Why a shared database

The existing Transform deployment already stores every domain row with a `user_id` foreign key
to `users.id`. A separate database would require a cross-service data migration and either
duplicated user projections or network calls on every request. Sharing the database keeps the
foreign keys valid while ownership is enforced by convention and migrations: identity owns the
auth tables; transform migrations do not alter them.

The cost is migration coordination. Mitigations:

- Identity's baseline migration is idempotent and adopts existing tables.
- Production runs migrations as a one-shot job (`RUN_MIGRATIONS=false` at boot).
- Release order is identity first, then transform.
- Identity never drops transform-owned columns; transform never drops identity-owned tables.

## MCP grant split

| Data | Owner | Why |
| --- | --- | --- |
| OAuth client, grant status, scopes, codes, tokens | identity | Subject-level capabilities and consent are portable across projects |
| Folder id, folder access mode, history scope | transform | They reference transform's folder tree and conversion history |

The identity consent page calls transform's internal folder endpoint to render options and
writes the selected binding back to transform after the grant is created. Transform resolves the
grant status through a short-cached introspection call, so pause/revoke takes effect within
~30 seconds.
