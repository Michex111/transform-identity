# Shared-database adoption and cutover

## Ownership

| Identity-owned | Transform-owned |
| --- | --- |
| `users` | `user_settings` |
| `api_keys` | `user_quota` |
| `oauth_clients` | `mcp_grant_folder_scope` |
| `oauth_grants` | jobs, files, folders, credits, subscriptions, workspaces |
| `oauth_authorization_codes` | |
| `oauth_tokens` | |

Historical transform migrations are never edited. Future transform migrations must not alter
identity-owned tables. Identity migrations never drop transform-owned data.

## Baseline migration

`0001_identity_baseline` inspects the database:

- If `users` exists, missing columns are added (all operations are additive and nullable or
  defaulted).
- If `api_keys` exists, `key_prefix` and `revoked_at` are added.
- If the MCP OAuth tables exist, creation is skipped; `0002_oauth_genericize` renames
  `mcp_oauth_clients` → `oauth_clients`, `mcp_agent_grants` → `oauth_grants`,
  `mcp_oauth_codes` → `oauth_authorization_codes`, and `mcp_oauth_tokens` → `oauth_tokens`.
- On a fresh database it creates the full identity schema directly.

Run once, before the transform release that stops writing auth tables:

```bash
uv run alembic -c packages/identity/alembic.ini upgrade head
```

In production, run it as a one-shot job with `RUN_MIGRATIONS=false` on both services so two
replicas cannot race.

## Transform migrations for the split

Apply after identity has adopted the tables:

1. `0029_user_settings`: create `user_settings`, copy `users.default_save_folder_id`.
2. `0030_user_quota`: create `user_quota`; initialize a row per existing user on demand.
3. `0031_mcp_grant_folder_scope`: create the table and copy `folder_access`, `folder_id`, and
   `history_scope` from `mcp_agent_grants` keyed by `grant_id`.
4. `0032_release_auth_tables`: documentation/assertion only; no destructive drops.

## Cutover

1. Deploy identity and run identity migrations. Both services can run; transform still owns auth
   behavior.
2. Add Nginx routes for `/api/users*`, `/api/v1/api-keys*`, OIDC paths, and the compatibility
   connected-apps path. Verify register/login/refresh/profile/API-key flows.
3. Switch transform to JWKS verification with a short HS256 dual-accept flag. Issue RS256 tokens
   from identity.
4. After `ACCESS_TOKEN_TTL_SECONDS` (plus clock skew), turn off HS256 acceptance.
5. Remove the legacy auth routers/services from transform.
6. Copy MCP folder scopes, switch token verification to identity introspection, retire the old
   provider.

## Rollback

- Keep the previous transform image and the `ALGORITHM=HS256` signing secret available until the
  new flow is verified.
- Route `/api/users*` and `/api/v1/api-keys*` back to transform, and restore the HS256 fallback.
- Re-enable the old MCP provider if the grant split fails.
- Never roll back by dropping identity tables: transform's existing rows still reference
  `users.id`.

## Verification queries

```sql
-- every transform user has an identity row (expected: 0)
select count(*) from user_files f left join users u on u.id = f.user_id where u.id is null;

-- API keys that still need a prefix backfill (expected: only legacy keys)
select count(*) from api_keys where key_prefix is null;

-- grants missing a local folder binding (expected: 0 for folder-scoped grants)
select count(*) from oauth_grants g
left join mcp_grant_folder_scope s on s.grant_id = g.id
where g.status = 'ACTIVE' and s.grant_id is null;
```
