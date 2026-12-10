# Frozen implementation contracts

This file is the coordination point between parallel workstreams. Treat it as an interface
contract: change it only in the orchestrator's integration pass.

## 1. Packages and entry points

| Package | Import | Entry point |
| --- | --- | --- |
| `packages/identity` | `transform_identity` | `transform_identity.main:app` |
| `packages/client` | `transform_identity_client` | library only |

The service depends on the client package for shared scope names and public models. The client
package must not import the service.

## 2. Configuration (service)

Environment variables (all read by `transform_identity.config.Settings`):

| Name | Default | Notes |
| --- | --- | --- |
| `ENVIRONMENT` | `development` | `development` or `production` |
| `APP_BASE_URL` | `http://localhost:5173` | SPA origin used in email links |
| `IDENTITY_ISSUER` | `http://localhost:8100` | `iss` claim and discovery base |
| `IDENTITY_AUDIENCES` | `["transform-api"]` | comma-separated or JSON list |
| `DATABASE_URL` | required | shared Postgres; async drivers normalised |
| `REDIS_URL` | unset | optional cache/rate-limit backend |
| `JWT_KEYS` | unset | JSON list of signing keys (see below) |
| `JWT_KEYS_FILE` | unset | path to a JSON key file; wins over `JWT_KEYS` |
| `ACCESS_TOKEN_TTL_SECONDS` | `300` | short-lived on purpose |
| `ID_TOKEN_TTL_SECONDS` | `300` | |
| `REFRESH_TOKEN_TTL_DAYS` | `30` | |
| `JWT_CLOCK_SKEW_SECONDS` | `30` | |
| `API_KEY_PREFIX` | `tr` | key format prefix |
| `API_KEY_CACHE_TTL_SECONDS` | `60` | positive introspection cache |
| `API_KEY_NEGATIVE_CACHE_TTL_SECONDS` | `5` | negative cache |
| `API_KEY_LAST_USED_REFRESH_SECONDS` | `300` | throttled update |
| `INTROSPECTION_CLIENT_ID` | `gateway` | gateway client credentials |
| `INTROSPECTION_CLIENT_SECRET` | required in production | |
| `GATEWAY_SHARED_SECRET` | unset | injected as `X-Gateway-Auth` |
| `INTERNAL_TOKEN` | unset | identity -> transform internal calls |
| `TRANSFORM_INTERNAL_BASE_URL` | `http://localhost:8000` | purge/folder callbacks |
| `EMAIL_BACKEND` | `console` | `console`, `smtp`, `resend` |
| `EMAIL_FROM_ADDRESS` | `no-reply@example.com` | |
| `EMAIL_FROM_NAME` | `Transform` | |
| `EMAIL_VERIFICATION_REQUIRED` | `true` | gate enforced only when a real transport exists |
| `EMAIL_VERIFICATION_TTL_HOURS` | `24` | |
| `EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS` | `60` | |
| `PASSWORD_RESET_TTL_MINUTES` | `60` | |
| `PASSWORD_RESET_RESEND_COOLDOWN_SECONDS` | `60` | |
| `SMS_BACKEND` | `console` | `console`, `twilio` |
| `PHONE_VERIFICATION_TTL_MINUTES` | `10` | |
| `PHONE_VERIFICATION_RESEND_COOLDOWN_SECONDS` | `60` | |
| `PHONE_VERIFICATION_MAX_ATTEMPTS` | `5` | |
| `ALLOWED_ORIGINS` | `["http://localhost:5173"]` | never `*` with credentials |
| `SESSION_COOKIE_NAME` | `__Host-identity_session` | hosted login |
| `SESSION_TTL_HOURS` | `12` | |
| `RUN_MIGRATIONS` | `true` | disable when a one-shot migration job runs |
| `LOG_LEVEL` | `INFO` | |

`JWT_KEYS` format:

```json
[
  {"kid": "2026-12-primary", "alg": "RS256", "private_key_pem": "-----BEGIN PRIVATE KEY-----\n...", "active": true},
  {"kid": "2026-09-previous", "alg": "RS256", "private_key_pem": "-----BEGIN PRIVATE KEY-----\n...", "active": false}
]
```

Exactly one key is active for signing; every key is published in JWKS for verification.
Production rejects `HS*`, `none`, missing `kid`, and keys shorter than 2048 bits.

## 3. JWT contract

Access token claims:

```json
{
  "iss": "https://identity.example",
  "sub": "42",
  "aud": "transform-api",
  "exp": 1760000000,
  "iat": 1760000000,
  "nbf": 1760000000,
  "jti": "uuid",
  "token_use": "access",
  "scope": "openid profile email api:full",
  "client_id": "transform-web",
  "username": "ada",
  "email": "ada@example.com",
  "email_verified": true,
  "tv": 1
}
```

ID tokens use `token_use="id"`, `aud=client_id`, and carry `nonce` when supplied.

Downstream rules:

- Verify signature with a key from JWKS whose `kid` matches.
- Require `iss == configured issuer`, `aud` is in the configured audience allowlist, `exp` is in
  the future with at most `JWT_CLOCK_SKEW_SECONDS` leeway, and `token_use == "access"`.
- Use `sub` as the user id. Do not trust profile claims for authorization; they are convenience.
- On unknown `kid`, refresh JWKS once (single-flight) and retry; never loop.

## 4. Discovery and OIDC endpoints

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| GET | `/.well-known/openid-configuration` | none | RFC 8414 + OIDC metadata |
| GET | `/.well-known/oauth-authorization-server` | none | same issuer metadata |
| GET | `/.well-known/jwks.json` | none | public keys, `Cache-Control: public, max-age=300` |
| GET | `/oauth/authorize` | cookie or redirect to `/login` | code + PKCE S256 |
| POST | `/oauth/authorize` | cookie + CSRF | consent decision |
| POST | `/oauth/token` | client auth / PKCE | `authorization_code`, `refresh_token`, `client_credentials` |
| GET | `/oauth/userinfo` | Bearer | `sub`, `username`, `email`, `email_verified`, `phone_number`, `phone_verified` |
| POST | `/oauth/introspect` | Basic client auth | tokens and API keys |
| POST | `/oauth/revoke` | client auth | access or refresh token |
| POST | `/oauth/register` | none, rate-limited | RFC 7591 dynamic registration |
| GET/POST | `/login` | none | hosted login form |
| GET/POST | `/consent` | session cookie | hosted consent form |
| POST | `/logout` | session cookie | clears session |

Error responses use `{"detail": {"code": "...", "message": "..."}}` for compatibility endpoints,
and standard OAuth `{"error": "...", "error_description": "..."}` for OAuth endpoints.

## 5. Compatibility API (SPA)

These must keep their request/response shapes from `transform-api`.

| Method | Path | Request | Response |
| --- | --- | --- | --- |
| POST | `/api/users/register` | `UserCreateRequest` | `UserResponse` 201 |
| POST | `/api/users/token` | form `username`, `password` | `TokenResponse` |
| POST | `/api/users/refresh` | `{refresh_token}` | `TokenResponse` |
| POST | `/api/users/verify-email` | `{token}` | `{ok, already_verified, username, message}` |
| POST | `/api/users/resend-verification` | `{email}` | `{message}` 202 |
| POST | `/api/users/forgot-password` | `{email}` | `{message}` 202 |
| POST | `/api/users/reset-password` | `{token,new_password}` | `{ok, username, message}` |
| GET | `/api/users/me` | Bearer | `UserResponse` |
| PATCH | `/api/users/me` | `UpdateProfileRequest` | `UserResponse` |
| POST | `/api/users/me/password` | `{current_password,new_password}` | 204 |
| POST | `/api/users/me/avatar` | multipart `file` | `UserResponse` |
| DELETE | `/api/users/me/avatar` | Bearer | `UserResponse` |
| POST | `/api/users/me/phone` | `{phone_number}` | `PhoneVerificationStatusResponse` |
| POST | `/api/users/me/phone/resend` | `{phone_number}` | `PhoneVerificationStatusResponse` |
| POST | `/api/users/me/phone/verify` | `{code}` | `PhoneVerificationStatusResponse` |
| DELETE | `/api/users/me/phone` | Bearer | 204 |
| DELETE | `/api/users/me` | `{password,confirm}` | 204 |
| POST | `/api/v1/api-keys` | `APIKeyCreateRequest` | `APIKeyCreateResponse` 201 |
| GET | `/api/v1/api-keys` | Bearer | `APIKeyListResponse` |
| DELETE | `/api/v1/api-keys/{key_id}` | Bearer | 204 |
| GET | `/api/v1/user/profile` | Bearer | `UserResponse` |
| GET/POST | `/api/v1/mcp/authorize` | Bearer | JSON consent contract |
| GET | `/api/v1/oauth/connected-apps` | Bearer | `{apps:[...]}`, includes folder binding |
| PATCH | `/api/v1/oauth/connected-apps/{grant_id}` | Bearer | optional `status`, `scopes`, `folder_access`, `folder_id`, `history_scope` |
| DELETE | `/api/v1/oauth/connected-apps/{grant_id}` | Bearer | 204 |
| GET/PATCH/DELETE | `/api/v1/mcp/connected-apps[...]` | Bearer | compatibility aliases |

`UserResponse` fields: `id`, `username`, `email`, `is_active`, `created_at`, `email_verified`,
`first_name`, `last_name`, `display_name`, `initials`, `avatar_url`, `phone_number`,
`phone_verified`, `default_save_folder_id`.

`TokenResponse`: `access_token`, `token_type="bearer"`, `refresh_token`, `expires_in`.

## 6. API-key contract

Format: `tr_<8-char prefix>_<43-char secret>` (prefix is Crockford base32 of random bytes;
secret is `token_urlsafe(32)`).

Storage: `key_prefix` (indexed), `key` = SHA-256 hex of the full plaintext. The plaintext is
returned exactly once at creation. Legacy keys without a prefix remain valid via the unique hash
index; on first successful validation the prefix is backfilled.

Introspection request:

```
POST /oauth/introspect
Authorization: Basic <introspection client credentials>
Content-Type: application/x-www-form-urlencoded

token=tr_...&token_type_hint=api_key
```

Active API-key response:

```json
{
  "active": true,
  "token_type": "api_key",
  "sub": "42",
  "user_id": 42,
  "username": "ada",
  "key_id": "uuid",
  "client_id": "gateway",
  "scope": "api:full",
  "rate_limit_per_minute": 100,
  "exp": 1760000000
}
```

Inactive response: `{"active": false}` with HTTP 200 (RFC 7662). Malformed/unknown credentials
return `401` only when the caller itself is unauthenticated.

## 7. Gateway trust contract

The gateway:

1. Removes inbound `X-Auth-*` and `X-Gateway-*` headers.
2. If `X-API-Key` is present, calls `/oauth/introspect` (cached 60 s positive, 5 s negative).
3. On `active=true`, forwards:
   - `X-Auth-Subject: <sub>`
   - `X-Auth-Key-Id: <key_id>`
   - `X-Auth-Method: api_key`
   - `X-Auth-Scopes: <scope>`
   - `X-Gateway-Auth: <GATEWAY_SHARED_SECRET>`
4. On inactive, responds `401` with `WWW-Authenticate: ApiKey`.
5. Leaves `Authorization: Bearer` untouched; downstream verifies it through JWKS.

Downstream services accept `X-Auth-*` only when `X-Gateway-Auth` matches the shared secret in
constant time. Direct/internal traffic must use a bearer token.

## 8. Internal transform endpoints

Protected by `X-Internal-Token: <INTERNAL_TOKEN>`; never routed by the gateway.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/internal/accounts/{user_id}/purge` | Idempotently delete transform-owned rows and folder scopes for a user |
| GET | `/internal/mcp/folders?user_id=...` | Folder options for the hosted consent screen |
| GET | `/internal/mcp/grants/{grant_id}/folder-scope` | Read the stored folder/history binding |
| PUT | `/internal/mcp/grants/{grant_id}/folder-scope` | Persist folder/history choice for a grant |
| DELETE | `/internal/mcp/grants/{grant_id}` | Remove local folder scope on revocation |

Identity-side endpoints consumed by resource services (also `X-Internal-Token`):

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/internal/users/{user_id}/api-key-count` | Active key count for a dashboard |
| POST | `/internal/grants/{grant_id}/status` | Pause/resume/revoke on behalf of a resource service |

Responses are JSON; all operations must be idempotent.

## 9. Table ownership

| Table | Owner |
| --- | --- |
| `users` | identity |
| `api_keys` | identity |
| `oauth_clients` | identity |
| `oauth_grants` | identity |
| `oauth_authorization_codes` | identity |
| `oauth_tokens` | identity |
| `user_settings` | transform |
| `user_quota` | transform |
| `mcp_grant_folder_scope` | transform |
| all jobs/files/credits/subscriptions/workspaces | transform |

Historical transform migrations stay untouched. Identity's baseline adopts existing tables
idempotently. Future transform migrations must not alter identity-owned tables.

## 10. Client library public API

```python
from transform_identity_client import (
    IdentityConfig,
    Principal,
    TokenVerifier,
    JWKSCache,
    IntrospectionClient,
    current_principal,
    current_user,
    gateway_principal,
)
```

`Principal` fields: `id: int`, `username: str | None`, `email: str | None`,
`email_verified: bool`, `scopes: frozenset[str]`, `client_id: str | None`,
`method: Literal["jwt", "api_key"]`, `raw_claims: dict[str, Any]`.

`TokenVerifier(config, jwks_cache=None).verify(token) -> Principal` raises
`InvalidTokenError` on any failure. It performs no network I/O unless the JWKS cache is empty or
an unknown `kid` requires one refresh.

`IntrospectionClient(config, client_id, client_secret, cache_ttl=60).introspect_api_key(key)`
returns `IntrospectionResult(active, subject, user_id, key_id, scopes, rate_limit_per_minute,
expires_at)` and caches positive/negative results in-process (Redis adapter optional).

`gateway_principal(request, shared_secret)` returns a `Principal` only when the gateway header
matches; otherwise `None`.

## 11. Internal Python interfaces (agent coordination)

These signatures are frozen for Wave 1/2. Imports are direct module imports; do not add
re-exports to `services/__init__.py`.

### `transform_identity.services.errors` (owned by `identity-auth`)

```python
class ServiceError(Exception): ...
class ConflictError(ServiceError): ...
class NotFoundError(ServiceError): ...
class InvalidCredentialsError(ServiceError): ...
class AccountInactiveError(ServiceError): ...
class EmailNotVerifiedError(ServiceError):
    def __init__(self, email: str) -> None: ...
```

### `transform_identity.services.users` (owned by `identity-auth`)

```python
async def get_user_by_id(db, user_id: int) -> UserModel | None
async def resolve_login_user(db, identifier: str) -> tuple[UserModel | None, str]
async def create_user(db, *, username: str, email: str, password: str,
                      first_name: str | None = None, last_name: str | None = None) -> UserModel
async def authenticate_credentials(db, identifier: str, password: str) -> UserModel
async def update_password(db, user: UserModel, new_password: str) -> None
def user_response(user: UserModel) -> UserResponse
async def issue_token_response(user: UserModel, *, client_id: str = "transform-web",
                               scope: str = "openid profile email api:full") -> TokenResponse
```

`authenticate_credentials` raises `InvalidCredentialsError`, `AccountInactiveError`, or
`EmailNotVerifiedError`; it performs the dummy-hash timing equalisation and respects the
verification gate. `issue_token_response` signs an RS256 access token plus a rotating opaque
refresh token.

### `transform_identity.services.api_keys` (owned by `identity-auth`)

```python
async def create_api_key(db, *, user_id: int, name: str, expires_in_days: int | None,
                         rate_limit_per_minute: int) -> tuple[str, APIKeyModel]
async def list_api_keys(db, user_id: int) -> list[APIKeyModel]
async def revoke_api_key(db, key_id: str, user_id: int) -> APIKeyModel | None
async def authenticate_api_key(db, raw_key: str) -> APIKeyModel | None
async def introspect_api_key(db, raw_key: str) -> dict
```

`introspect_api_key` returns a fully populated RFC 7662 payload (with `active` false when the
key is not valid) and never raises for an unknown key.

### `transform_identity.ports` (owned by `identity-auth`)

```python
@dataclass(frozen=True)
class EmailMessage:
    to: str
    subject: str
    text: str
    html: str | None = None

@dataclass(frozen=True)
class SmsMessage:
    to: str
    body: str

class EmailPort(Protocol):
    async def send(self, message: EmailMessage) -> None: ...

class SmsPort(Protocol):
    async def send(self, message: SmsMessage) -> None: ...

class ResourcePolicyPort(Protocol):
    async def list_folders(self, user_id: int) -> list[dict[str, Any]]: ...
    async def get_grant_folder_scope(self, grant_id: str) -> dict[str, Any] | None: ...
    async def set_grant_folder_scope(self, *, grant_id: str, user_id: int,
                                     folder_access: str, folder_id: str | None,
                                     history_scope: str) -> bool: ...
    async def delete_grant_folder_scope(self, grant_id: str) -> bool: ...
    async def purge_account(self, user_id: int) -> None: ...

class ImageTranscoderPort(Protocol):
    async def to_webp(self, data: bytes) -> bytes: ...

class RateLimiterPort(Protocol):
    def allow(self, key: str) -> bool: ...
```

`transform_identity.adapters.email` exposes `get_email_sender() -> EmailPort` and
`transform_identity.adapters.sms` exposes `get_sms_sender() -> SmsPort` (both cached).
The other adapters (`TransformResourcePolicy`, `PillowImageTranscoder`,
`InMemoryRateLimiter`) are assembled in `transform_identity.bootstrap` and injected through
`transform_identity.api.deps`; application code should not import them directly.

### `transform_identity.services.oauth_clients` (owned by `identity-oidc`)

```python
async def get_client(db, client_id: str) -> OAuthClientModel | None
async def create_client(db, *, client_name: str, redirect_uris: list[str],
                        scopes: list[str], token_endpoint_auth_method: str = "none",
                        is_first_party: bool = False) -> tuple[OAuthClientModel, str | None]
async def verify_client_secret(client: OAuthClientModel, secret: str) -> bool
```

### `transform_identity.services.grants` (owned by `identity-oidc`, extended by `identity-grants`)

```python
async def get_grant(db, grant_id: str) -> OAuthGrantModel | None
async def get_or_create_grant(db, *, user: UserModel, client: OAuthClientModel,
                              scopes: list[str], resource: str | None) -> OAuthGrantModel
async def is_grant_active(grant: OAuthGrantModel) -> bool
```

Wave 2 `identity-grants` may add new modules but must not edit `services/oauth_clients.py` or
the three functions above; it may add `services/grant_management.py` and
`api/routers/connected_apps.py`.

### `transform_identity.services.oidc` (owned by `identity-oidc`)

```python
async def issue_authorization_code(...) -> str
async def exchange_authorization_code(...) -> dict
async def rotate_refresh_token(...) -> dict
async def revoke_token(...) -> None
```

The OIDC router and the hosted pages are the only callers.

### `transform_identity.services.refresh_tokens` (owned by `identity-auth`, used by OIDC)

```python
async def issue_refresh_token(db, *, user: UserModel, client_id: str, scopes: str,
                              resource: str | None = None,
                              family_id: str | None = None) -> str
async def rotate_refresh_token(db, raw_token: str, *, client_id: str) -> tuple[OAuthTokenModel, str]
async def revoke_refresh_token(db, raw_token: str) -> None
```

Refresh tokens are opaque, stored only as SHA-256 digests in `oauth_tokens` (`kind="refresh"`),
rotate on every use, and reuse of a rotated token revokes the whole family. `rotate_refresh_token`
raises `InvalidTokenError` for unknown/expired/reused values.
