# Deployment

This directory contains the container images, Compose stacks, and the nginx
perimeter for **transform-identity** (and the optional integration with the
sibling **transform** repository).

```
browser / SPA / clients
        │
        ▼
   nginx :80 (published :8080)          deployment/nginx/
        ├── identity_backend  identity:8100   FastAPI (deployment/docker/Dockerfile)
        │      ├── /oauth/...  /.well-known/...
        │      ├── /api/users...  /api/v1/api-keys...
        │      └── /login /consent /logout
        └── api_backend       api:8000         transform-api (optional overlay)
               ├── /api/...   (bearer OR gateway-attested API key)
               └── /mcp
        │
        ├── postgres (shared with transform)  identity owns users/api_keys/oauth_*
        └── redis    (optional cache/rate-limit)
```

## Routes

| Path | Upstream | Authentication |
| --- | --- | --- |
| `GET /health`, `/ready`, `/metrics` | identity | none (ops; probes bypass the API rate limit) |
| `/.well-known/` | identity | none (discovery, JWKS) |
| `/oauth/token`, `/oauth/introspect`, `/oauth/register` | identity | per endpoint; **strict rate limit** |
| `/oauth/` (authorize, userinfo, revoke, …) | identity | per endpoint; normal API rate limit |
| `/login`, `/consent`, `/logout` | identity | none / session cookie; strict rate limit |
| `/api/users/register`, `/api/users/token`, `/api/users/forgot-password`, `/api/users/reset-password`, `/api/users/resend-verification` | identity | none; **strict rate limit** |
| `/api/users`, `/api/users/` | identity | bearer (profile, refresh, verify-email, avatars, phone) |
| `/api/v1/api-keys`, `/api/v1/api-keys/` | identity | bearer |
| `/api/v1/mcp/connected-apps` (compat alias) | identity | bearer |
| `/api/` | transform-api | bearer **or** `X-API-Key` validated by the gateway |
| `/mcp`, `/mcp/` | transform-api | bearer forwarded; no gateway API-key check |
| anything else | nginx | `404` JSON |

Precedence: exact locations win, then the longest prefix — so identity's
`/api/users/` and `/api/v1/api-keys` routes take priority over transform's
`/api/` catch-all.

## Files

| Path | What |
| --- | --- |
| `deployment/docker/Dockerfile` | identity runtime image (Python 3.14 slim, uv, non-root, `/health` healthcheck) |
| `deployment/docker/entrypoint.sh` | optional `WAIT_FOR_DB=1` pre-start gate, then `exec` the CMD |
| `deployment/docker/compose.yaml` | local stack: postgres, redis, identity, nginx (`:8080`) |
| `deployment/docker/compose.integration.yaml` | optional overlay adding transform-api from the sibling repo |
| `deployment/nginx/` | gateway config (see `deployment/nginx/README.md`) |
| `scripts/generate_keys.py` | generate a `JWT_KEYS` entry (RS256/ES256) |
| `scripts/wait_for_db.py` | bounded database readiness probe |
| `render.yaml` | Render Blueprint for the identity web service |
| `deployment/tests/test_nginx_config.sh` | static assertions + `nginx -t` |

## Local development

```bash
cp .env.example .env          # gitignored; set real local secrets
docker compose -f deployment/docker/compose.yaml up --build
# gateway:  http://localhost:8080
# identity: http://localhost:8100  (published for discovery/JWKS)
```

Without the integration overlay there is no `api` service; `/api/` and `/mcp`
return `502` because the upstream cannot resolve. That is intentional — the
gateway starts regardless (`resolve` upstreams) and the identity surface works.

Full integration (requires the sibling `transform` checkout):

```bash
docker compose \
  -f deployment/docker/compose.yaml \
  -f deployment/docker/compose.integration.yaml \
  up --build
```

`compose.integration.yaml` assumes `transform/` and `transform-identity/` are
siblings. It pins `IDENTITY_ISSUER=http://identity:8100` for both services so
tokens minted in-network validate inside the transform-api container. Browser
flows should instead set a publicly reachable issuer (e.g.
`http://localhost:8080`) — see the notes in that file.

> Compose interpolation (`${VAR:-default}`) reads the shell environment and the
> `--env-file`/project `.env`, **not** a service's `env_file`. The gateway
> secrets (`GATEWAY_SHARED_SECRET`, `INTROSPECTION_BASIC_AUTH`) are therefore
> normalised through the same interpolation for identity and nginx so they can
> never disagree. To use values from the root `.env` for those, run
> `docker compose --env-file .env -f deployment/docker/compose.yaml up`.

## Required configuration

Everything is environment-driven. Never bake secrets into images or Compose
files. Local Compose uses interpolation defaults that are safe only locally.

### identity (`packages/identity`)

| Variable | Notes |
| --- | --- |
| `DATABASE_URL` | **Required.** Shared Transform Postgres. Compose points it at the `postgres` service. |
| `IDENTITY_ISSUER` | Public issuer URL; must equal the `iss` claim and be reachable by clients + transform-api for discovery/JWKS. |
| `IDENTITY_AUDIENCES` | JSON/CSV list, default `["transform-api"]`. |
| `JWT_KEYS` / `JWT_KEYS_FILE` | Asymmetric signing keys (see *Key rotation*). Production rejects HS*, `none`, missing `kid`, <2048-bit. |
| `GATEWAY_SHARED_SECRET` | The value the gateway injects as `X-Gateway-Auth`; downstream services (identity/transform) must be configured with the same value to trust `X-Auth-*`. |
| `INTROSPECTION_CLIENT_ID` / `INTROSPECTION_CLIENT_SECRET` | Gateway client credentials; the gateway authenticates to `/oauth/introspect` with HTTP Basic. |
| `INTERNAL_TOKEN` | Identity → transform internal callbacks (`/internal/...`). |
| `TRANSFORM_INTERNAL_BASE_URL` | e.g. `http://transform-api:8000`. |
| `SESSION_SECRET`, `PHONE_CODE_SECRET` | Required in production. |
| `ALLOWED_ORIGINS`, `APP_BASE_URL` | SPA origin(s). Never `*` with credentials. |
| `REDIS_URL` | Optional cache/rate-limit backend. |
| `RUN_MIGRATIONS` | `true` for single-instance local; `false` in production (run migrations first). |
| `EMAIL_*`, `SMS_*` | Transport config; `console` in development. |

### gateway (nginx)

| Variable | Notes |
| --- | --- |
| `GATEWAY_SHARED_SECRET` | Injected as `X-Gateway-Auth` after a successful API-key introspection. Must match transform-api’s value. Use a hex/base64 value (no spaces, quotes, `$`). |
| `INTROSPECTION_BASIC_AUTH` | `base64("<INTROSPECTION_CLIENT_ID>:<INTROSPECTION_CLIENT_SECRET>")`. Recompute when the secret changes: `printf '%s:%s' "$ID" "$SECRET" \| base64 -w0`. |

### transform-api (integration overlay)

| Variable | Notes |
| --- | --- |
| `DATABASE_URL` | Same shared Postgres. |
| `IDENTITY_ISSUER`, `IDENTITY_AUDIENCES` | Must match identity so bearer tokens validate. |
| `GATEWAY_SHARED_SECRET` | Trust `X-Auth-*` only when this matches. |
| `INTERNAL_TOKEN` | Authenticate identity’s internal callbacks. |
| `REDIS_URL`, S3/B2/object-store config | As required by transform. Object storage is **not** provisioned by this repo. |

## Deploying on Render

`render.yaml` is a Blueprint for one Docker web service. It intentionally asks
for **two** values at sync time:

| Variable | Where it comes from |
| --- | --- |
| `DATABASE_URL` | The shared Transform Postgres (Neon or Render Postgres). |
| `JWT_KEYS` | `uv run python scripts/generate_keys.py --json-only` — paste the JSON array. |

Everything else is either fixed in the Blueprint, generated by Render, or
optional:

- **Generated by Render** (`SESSION_SECRET`, `PHONE_CODE_SECRET`,
  `INTROSPECTION_CLIENT_SECRET`, `GATEWAY_SHARED_SECRET`, `INTERNAL_TOKEN`).
  Read them from the dashboard and copy `GATEWAY_SHARED_SECRET` and
  `INTERNAL_TOKEN` into transform-api, which must use the same values.
- **Derived**: `IDENTITY_ISSUER` comes from `RENDER_EXTERNAL_URL`, so `iss` and
  the discovery document point at the hostname Render actually assigned.
- **Optional, add in the dashboard when needed**: `REDIS_URL`,
  `ALLOWED_ORIGINS`, `APP_BASE_URL`, `TRANSFORM_INTERNAL_BASE_URL`, and a
  custom-domain `IDENTITY_ISSUER`. `ALLOWED_ORIGINS` must be set before the SPA
  calls identity cross-origin.

`preDeployCommand` runs the Alembic upgrade before traffic switches, so the
shared database is adopted before the first request. The service boots with
`RUN_MIGRATIONS=false` so replicas never race.

Plan note: the Blueprint uses `starter`. A `free` instance spins down and adds
roughly 50 seconds of cold start to the first authentication request after
idle, which the gateway will surface as a timeout.

Steps:

1. In the Render dashboard: **New → Blueprint**, pick this repository, branch
   `main`. Render reads `render.yaml`.
2. Paste `DATABASE_URL` and `JWT_KEYS` when prompted, then apply.
3. Wait for the pre-deploy migration, then open
   `https://<service>.onrender.com/health` and `/.well-known/jwks.json`.
4. Copy `GATEWAY_SHARED_SECRET` and `INTERNAL_TOKEN` into transform-api, and set
   `IDENTITY_ISSUER` there to `https://<service>.onrender.com`.

## Release order

Migrations are additive/idempotent and identity **owns** `users`, `api_keys`,
and the `oauth_*` tables (`docs/contracts.md` §9). Ship in this order:

1. **Identity migrations against the shared Postgres** —
   `uv run alembic -c packages/identity/alembic.ini upgrade head`
   (Render: `preDeployCommand` in `render.yaml`). The baseline adopts existing
   tables idempotently. Do this **before** any new code reads the new columns.
2. **Deploy identity** (`RUN_MIGRATIONS=false` once migrations are a separate
   step, so N replicas do not race).
3. **Verify identity directly** — `/health`, `/ready`, and
   `/.well-known/jwks.json`.
4. **Cut the gateway auth routes to identity** (`/oauth/`, `/.well-known/`,
   `/api/users*`, `/api/v1/api-keys`, `/api/v1/mcp/connected-apps`). Leave
   `/api/` and `/mcp` on transform during the first cutover.
5. **Deploy transform** with the identity client library and the shared
   `GATEWAY_SHARED_SECRET`/`IDENTITY_ISSUER`, then move `/api/` onto the new
   transform if it changed.
6. **Smoke test**: register/login, `/api/users/me` with a bearer token, create
   an API key, call `/api/...` with `X-API-Key` and confirm downstream receives
   `X-Auth-Subject`/`X-Gateway-Auth`, and confirm an invalid key gets `401`
   with `WWW-Authenticate: ApiKey`.

## Gateway trust boundary

See `deployment/nginx/README.md` and `docs/contracts.md` §7. Summary:

* inbound `X-Auth-*`, `X-Gateway-Auth`, and `X-API-Key` are stripped;
* on success the gateway injects `X-Auth-Subject`, `X-Auth-Key-Id`,
  `X-Auth-Method: api_key`, `X-Auth-Scopes`, and `X-Gateway-Auth`;
* `Authorization: Bearer` is forwarded untouched;
* inactive/unknown keys get `401` + `WWW-Authenticate: ApiKey`;
* downstream trusts `X-Auth-*` only when `X-Gateway-Auth` matches in constant
  time.

## Key rotation

`scripts/generate_keys.py` prints a JSON list suitable for `JWT_KEYS`; it never
writes into the repository by default.

```bash
# 1. Generate the new key (stdout only → store in your secret manager).
uv run python scripts/generate_keys.py --alg RS256 --kid 2026-12-primary
#    (or --alg ES256, or --output /run/secrets/jwt-keys.json outside the repo)
```

2. Update `JWT_KEYS`/`JWT_KEYS_FILE` so the **new** key is `"active": true` and
   every old key is `"active": false`. Exactly one key signs; all keys are
   published in JWKS so old access tokens still verify.
3. Deploy identity and confirm `/.well-known/jwks.json` lists both keys.
4. Wait longer than `ACCESS_TOKEN_TTL_SECONDS + JWT_CLOCK_SKEW_SECONDS`
   (300 s + 30 s by default) before removing the retired key. Refresh tokens
   are opaque and rotate on use; a compromised key should also be paired with a
   refresh-token family revocation.
5. Never reuse a `kid`; never commit a private key.

## Rollback

The gateway is the cutover point, so rollback is a routing change:

1. In `deployment/nginx/conf.d/identity.conf`, point the auth routes
   (`/api/users*`, `/api/v1/api-keys`, `/api/v1/mcp/connected-apps`, `/oauth/`,
   `/.well-known/`, `/login`, `/consent`, `/logout`) back at the previous
   service (the transform `api_backend`) and redeploy/reload the gateway:
   `docker compose exec nginx nginx -s reload`.
2. Keep the identity `JWT_KEYS` (including revoked/inactive keys) unchanged
   during the rollback window so any tokens already issued still verify.
3. **Do not drop identity-owned tables.** The baseline is idempotent; leaving
   the data in place lets a later retry resume. API keys validate by SHA-256
   hash (legacy keys without a prefix remain valid via the unique hash index).
4. If the gateway itself is unhealthy, restore the previous nginx config
   (the transform reference `nginx.conf`) and redeploy it.

## Validation

```bash
bash -n deployment/docker/entrypoint.sh
sh -n deployment/docker/entrypoint.sh
python3 -m py_compile scripts/generate_keys.py scripts/wait_for_db.py
bash deployment/tests/test_nginx_config.sh          # static + nginx -t
docker compose -f deployment/docker/compose.yaml config
docker compose -f deployment/docker/compose.yaml \
              -f deployment/docker/compose.integration.yaml config
```

## Notes / follow-ups

* **`nginx` runs a root master** (official image) to bind `:80`; workers drop to
  the `nginx` user. For a fully non-root gateway, use `nginx-unprivileged`, listen
  on `:8080` in-container, and publish `8080:8080`.
* **Images** are pinned to exact/minor tags (`postgres:16.10-alpine`,
  `redis:7.4-alpine`, `nginx:1.31.11-alpine`) and `uv` to `0.13.13`. Pin by
  digest for byte-for-byte reproducibility.
* **No `.dockerignore`** is committed (not in this workstream’s file scope), so
  the build context currently includes `.venv/` and `.git/`. Add one to speed up
  builds.
* **Negative cache TTL**: identity returns `200 {"active": false}` for inactive
  keys, so those responses share the 60 s positive cache. The 5 s negative rule
  applies to status-based negatives. Revocations therefore land within the
  60 s window the contract already specifies.
* **`/api/` and `/mcp` return `502`** when the integration overlay is not
  running; this is expected.
