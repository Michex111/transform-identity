# SPA API compatibility

The React SPA is not part of this repository. The identity service therefore keeps every
SPA-facing path and response shape from `transform-api` while adding the OIDC surface.

## Unchanged paths

See `docs/contracts.md` section 5 for the full table. The important invariants:

- `POST /api/users/token` accepts `application/x-www-form-urlencoded` with `username` and
  `password`, and returns `access_token`, `token_type`, `refresh_token`, `expires_in`.
- Registration returns `UserResponse` with `201`.
- Verification/resend/forgot-password keep their status codes (`200`/`202`) and generic bodies.
- Profile/avatar/phone responses keep the computed fields (`display_name`, `initials`,
  `avatar_url` as a data URL, phone status fields).
- API-key responses keep `id`, `name`, `key` (once), `prefix`, timestamps, and status.
- Errors use `{"detail": {"code", "message"}}` for compatibility endpoints.

## What changes for the SPA

Only the origin. The gateway routes `/api/users*` and `/api/v1/api-keys*` to identity, so the SPA
can keep calling the same base URL.

## Recommended SPA migration (later)

1. Add OIDC discovery from `{identity_origin}/.well-known/openid-configuration`.
2. Use authorization code + PKCE with `client_id=transform-web`, `redirect_uri` on the SPA origin,
   scopes `openid profile email offline_access api:full`.
3. Send users to the hosted login page; on return, exchange the code at `/oauth/token`.
4. Keep the refresh token in the existing storage location, or move to an HttpOnly cookie with a
   backend-for-frontend if the security posture allows it.
5. Remove the password grant once the OIDC flow is live.

## MCP connected apps

- New path: `/api/v1/oauth/connected-apps`.
- Compatibility path: `/api/v1/mcp/connected-apps` (gateway rewrite to identity).
- Folder access remains at `/api/v1/mcp/folder-access` on transform.
