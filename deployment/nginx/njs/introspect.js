// =============================================================================
// Gateway API-key introspection (njs access handler).
//
// Why njs instead of the `auth_request` module?
// ---------------------------------------------
// `auth_request` can only gate on the *status* (and read response headers) of
// its subrequest. The identity service's RFC 7662 `/oauth/introspect` returns
// HTTP 200 with `{"active": false}` in the BODY for an unknown/inactive API key
// (docs/contracts.md §6), so `auth_request` would treat it as "allowed". Stock
// nginx cannot parse that body; the pinned nginx image ships ngx_http_js_module,
// so this handler parses the JSON, enforces 401 for inactive keys, and exposes
// the attested values to `proxy_set_header X-Auth-*`.
//
// The actual HTTP call (and its cache/lock/stale behaviour) is a normal nginx
// proxy subrequest to `/_auth_introspect`, so `proxy_cache`, `proxy_cache_lock`
// and `proxy_cache_use_stale` still apply.
//
// Variables (created with `set` in auth_request.conf):
//   $gw_active, $gw_subject, $gw_key_id, $gw_method, $gw_scopes,
//   $gw_gateway_auth  - set on success, read by proxy_set_header
//   $gw_shared_secret - GATEWAY_SHARED_SECRET injected by envsubst
// =============================================================================

function str(value) {
    if (value === null || value === undefined) {
        return "";
    }
    return String(value);
}

async function access(r) {
    // No API key: leave the bearer/JWT path untouched. The X-Auth-* variables
    // stay empty, so nothing is injected and transform-api verifies the bearer
    // through JWKS.
    const apiKey = r.headersIn["X-API-Key"];
    if (!apiKey) {
        return;
    }

    let reply;
    try {
        // Method POST + the form body/credentials are configured on the
        // internal /_auth_introspect location (env-substituted Basic auth).
        reply = await r.subrequest("/_auth_introspect", { method: "POST" });
    } catch (e) {
        r.error("identity introspection subrequest failed: " + e);
        r.return(503);
        return;
    }

    // Upstream unavailable and no stale cache entry: fail closed with 503
    // rather than allowing the request through.
    if (!reply || reply.status === 0 || reply.status >= 500) {
        r.return(503);
        return;
    }

    // 401/403 (bad gateway client credentials) and any other non-200: deny.
    if (reply.status !== 200) {
        r.return(401);
        return;
    }

    let data;
    try {
        const body = reply.responseText !== undefined
            ? reply.responseText
            : reply.responseBody;
        data = JSON.parse(body);
    } catch (e) {
        r.error("identity introspection returned unparseable JSON");
        r.return(502);
        return;
    }

    if (data.active !== true) {
        r.return(401);
        return;
    }

    // Attest the principal for downstream services (docs/contracts.md §7).
    // Only now is X-Gateway-Auth populated, so an inactive/unknown key can
    // never produce a trusted header set even if it slips past a status check.
    r.variables.gw_active = "1";
    r.variables.gw_subject = str(data.sub !== undefined ? data.sub : data.user_id);
    r.variables.gw_key_id = str(data.key_id);
    r.variables.gw_method = "api_key";
    r.variables.gw_scopes = str(data.scope);
    r.variables.gw_gateway_auth = r.variables.gw_shared_secret;
}

export default { access };
