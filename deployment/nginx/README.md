# Gateway nginx configuration

This directory is the perimeter for the identity + transform services. One
public server on port 80 routes two upstreams:

```
                         ┌──────────────────────────────┐
  :80  ── nginx ────────▶│ identity_backend  identity:8100 │  auth / OIDC / API keys
                         │ api_backend       api:8000      │  transform resources + /mcp
                         └──────────────────────────────┘
```

## Files

| File | Rendered? | Purpose |
| --- | --- | --- |
| `nginx.conf` | static | main config: log format, body limit, rate-limit zones, introspection cache, njs import, `include`s |
| `conf.d/upstreams.conf` | static | `identity_backend` + `api_backend`, both with `resolve` so nginx starts before a peer does |
| `conf.d/identity.conf` | static | the single `server {}` block; identity routes, ops routes, security headers; includes the two snippets |
| `conf.d/transform.conf` | static | `/api/` (API-key gate + `X-Auth-*` injection) and `/mcp` (SSE) |
| `conf.d/auth_request.conf` | **envsubst** | trust-boundary defaults, `$gw_*` variables, and the cached `/_auth_introspect` proxy |
| `njs/introspect.js` | static | njs access handler that parses the introspection JSON body |

The two files that need secrets are mounted from the official nginx image's
templates directory and rendered at container start:

```text
/etc/nginx/templates/auth_request.conf.template -> /etc/nginx/conf.d/auth_request.conf
```

Substituted values (only variables present in the environment are replaced, so
nginx `$variables` are untouched):

| Variable | Meaning |
| --- | --- |
| `INTROSPECTION_BASIC_AUTH` | `base64("<client_id>:<client_secret>")` — the `Authorization` value is `Basic <this>` |
| `GATEWAY_SHARED_SECRET` | copied into `X-Gateway-Auth` only after identity attests an active key |

```bash
# Recompute the Basic value after changing the introspection client secret:
printf '%s:%s' "$INTROSPECTION_CLIENT_ID" "$INTROSPECTION_CLIENT_SECRET" | base64 -w0
```

## Why njs instead of the `auth_request` module

`auth_request` can only gate on the subrequest **status** (and read response
headers). Identity's RFC 7662 `/oauth/introspect` returns **HTTP 200** with
`{"active": false}` in the **body** for an unknown/inactive API key
(`docs/contracts.md` §6), so `auth_request` would treat it as “allowed”. Stock
nginx cannot parse that body.

The pinned image (`nginx:1.31.11-alpine`) ships `ngx_http_js_module`. The
`js_access introspect.access` handler:

1. does nothing when `X-API-Key` is absent (bearer/JWT path is untouched);
2. otherwise calls the internal `/_auth_introspect` location (a normal proxy, so
   `proxy_cache`, `proxy_cache_lock`, `proxy_cache_use_stale` still apply);
3. parses the JSON: `active === true` → allow + expose attested values; anything
   else → `401` (and `503` if identity is unreachable with no stale entry).

This means **no change to the identity service is required** to enforce the
gateway contract.

## Trust boundary (`docs/contracts.md` §7)

Applied at server scope in `auth_request.conf`, and re-applied in `/api/`:

* inbound `X-Auth-*`, `X-Gateway-Auth`, and `X-API-Key` are always stripped;
* on a valid API key the gateway injects
  `X-Auth-Subject`, `X-Auth-Key-Id`, `X-Auth-Method: api_key`,
  `X-Auth-Scopes`, and `X-Gateway-Auth: $GATEWAY_SHARED_SECRET`;
* `Authorization: Bearer …` is forwarded untouched for downstream JWKS
  verification;
* an invalid/inactive key returns `401` with `WWW-Authenticate: ApiKey`.

Downstream services must only trust `X-Auth-*` when `X-Gateway-Auth` matches the
shared secret (constant-time compare), per the contract.

## Caching

The introspection call is cached by the API key header:

* `proxy_cache_methods … POST` (POST is not cached by default);
* `200` → 60 s (positive);
* `401/403/404` → 5 s (negative);
* `proxy_cache_lock` collapses concurrent misses, `proxy_cache_background_update`
  refreshes in the background, and `proxy_cache_use_stale` serves the last
  attestation while identity is unhealthy.

Note: because identity returns `200` (not `401`) for an inactive key, those
bodies are cached for the 60 s positive window. The `5 s` rule applies to
status-based negatives (for example, a gateway client-auth `401`). Revocation
therefore takes effect within the positive-cache window (≤60 s), which is the
same window the contract specifies for API-key introspection caching.

## Routes

See `deployment/README.md` for the full route table and release/rollback steps.

## Validation

```bash
# Static assertions + nginx -t (native nginx if available, else the pinned
# image via Docker; set NGINX_TEST_PULL=1 to pull it first).
bash deployment/tests/test_nginx_config.sh
```

The test mounts the real files at the real container paths and runs
`nginx -t` **through the image entrypoint**, so envsubst rendering and the njs
import are exercised exactly as in production.
