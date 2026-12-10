# Security key management

## JWT signing keys

Generate with:

```bash
uv run python scripts/generate_keys.py --alg RS256 --kid 2026-12-primary
```

The command prints a JSON list; put it in `JWT_KEYS` or write it to a secret-mounted file and set
`JWT_KEYS_FILE`. Exactly one key is `"active": true`; it signs. Every key in the list is published
at `/.well-known/jwks.json` for verification.

Rules:

- Use RS256 (2048+ bit) or ES256. Production rejects HS256 and `none`.
- Private keys live in the platform secret store, never in the repo or logs.
- Rotate by adding a new active key while keeping the previous key in the list (inactive) for at
  least the maximum token lifetime, then remove it.
- Emergency rotation: remove the compromised key and deploy. Tokens signed by it fail
  immediately; clients refresh from the new key.
- `ACCESS_TOKEN_TTL_SECONDS` defaults to 300, which bounds the revocation window for a leaked
  access token.

## API keys

Format: `tr_<8-char base32 prefix>_<43-char secret>`.

- The database stores `key_prefix` (indexed, non-secret) and SHA-256(full key).
- The plaintext is returned once at creation and never again.
- Validation: prefix-indexed lookup, constant-time digest comparison, positive cache 60 s,
  negative cache 5 s. Revocation invalidates the cache entry.
- Legacy `tr_<43-char>` keys have no prefix; they remain valid through the unique digest index and
  gain a prefix on first successful use.
- `last_used_at` is refreshed at most every 5 minutes to avoid hot-row updates.

## Gateway shared secret

`GATEWAY_SHARED_SECRET` is written by Nginx as `X-Gateway-Auth` after a successful introspection.
Downstream compares it in constant time and rejects any `X-Auth-*` headers without it. The
gateway strips those headers from inbound requests, so a client cannot self-assert an identity.

## Introspection credentials

Nginx authenticates to `/oauth/introspect` with `INTROSPECTION_CLIENT_ID` /
`INTROSPECTION_CLIENT_SECRET` (HTTP Basic). The secret must be a long random value and rotated
like any other credential.

## Internal service token

`INTERNAL_TOKEN` protects `/internal/*` on transform (account purge, folder callbacks). It is a
separate secret from the gateway secret so rotating one does not affect the other.

## Other secrets

- `SESSION_SECRET` signs the hosted-login cookie.
- `PHONE_CODE_SECRET` keys the 6-digit SMS code HMAC. Rotating it invalidates outstanding codes
  (users can request a new one).
- Database, Redis, email, SMS, and object-storage credentials stay in the platform secret store.
