#!/usr/bin/env bash
# =============================================================================
# Static + syntactic validation for the gateway nginx configuration.
#
#   bash deployment/tests/test_nginx_config.sh
#
# 1. Always runs static assertions over the checked-in config (fast, no deps).
# 2. If `nginx` is installed, renders the env-substituted templates into a temp
#    prefix and runs `nginx -t`.
# 3. Otherwise, if the pinned nginx Docker image is present locally (or
#    NGINX_TEST_PULL=1), runs `nginx -t` in a throwaway container using the real
#    entrypoint/envsubst mechanism.
#
# Exit code is non-zero on the first failed assertion or failed nginx -t.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
NGINX_DIR="${REPO_ROOT}/deployment/nginx"
NGINX_TEST_IMAGE="${NGINX_TEST_IMAGE:-nginx:1.31.11-alpine}"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

assert_contains() {
    local file="$1" pattern="$2"
    [[ -f "$file" ]] || fail "missing file: $file"
    grep -qF -- "$pattern" "$file" || fail "expected '${pattern}' in ${file#${REPO_ROOT}/}"
}

echo "== static assertions =="
for f in nginx.conf \
         conf.d/upstreams.conf \
         conf.d/identity.conf \
         conf.d/transform.conf \
         conf.d/auth_request.conf; do
    [[ -f "${NGINX_DIR}/${f}" ]] || fail "missing ${NGINX_DIR}/${f}"
done

# Upstreams (must include a resolver-driven, lazily-resolved api + identity).
assert_contains "${NGINX_DIR}/conf.d/upstreams.conf" "upstream identity_backend"
assert_contains "${NGINX_DIR}/conf.d/upstreams.conf" "server identity:8100 resolve"
assert_contains "${NGINX_DIR}/conf.d/upstreams.conf" "upstream api_backend"
assert_contains "${NGINX_DIR}/conf.d/upstreams.conf" "server api:8000 resolve"

# Main config: cache + rate-limit zones + njs module.
assert_contains "${NGINX_DIR}/nginx.conf" "proxy_cache_path /var/cache/nginx/introspect"
assert_contains "${NGINX_DIR}/nginx.conf" "zone=guest:10m"
assert_contains "${NGINX_DIR}/nginx.conf" "zone=api:10m"
assert_contains "${NGINX_DIR}/nginx.conf" "zone=identity_auth:10m"
assert_contains "${NGINX_DIR}/nginx.conf" "include /etc/nginx/conf.d/upstreams.conf"
assert_contains "${NGINX_DIR}/nginx.conf" "load_module modules/ngx_http_js_module.so"
assert_contains "${NGINX_DIR}/nginx.conf" "js_import introspect from /etc/nginx/njs/introspect.js"

# Identity routes.
assert_contains "${NGINX_DIR}/conf.d/identity.conf" "listen      80"
assert_contains "${NGINX_DIR}/conf.d/identity.conf" "location /oauth/"
assert_contains "${NGINX_DIR}/conf.d/identity.conf" "location /.well-known/"
assert_contains "${NGINX_DIR}/conf.d/identity.conf" "location /api/users/"
assert_contains "${NGINX_DIR}/conf.d/identity.conf" "location /api/v1/api-keys"
assert_contains "${NGINX_DIR}/conf.d/identity.conf" "location /api/v1/mcp/connected-apps"
assert_contains "${NGINX_DIR}/conf.d/identity.conf" "limit_req zone=identity_auth"

# transform routes + SSE + trust-boundary injection.
assert_contains "${NGINX_DIR}/conf.d/transform.conf" "location /api/"
assert_contains "${NGINX_DIR}/conf.d/transform.conf" "location = /mcp"
assert_contains "${NGINX_DIR}/conf.d/transform.conf" "proxy_buffering off"
assert_contains "${NGINX_DIR}/conf.d/transform.conf" "js_access introspect.access"
assert_contains "${NGINX_DIR}/conf.d/transform.conf" "X-Auth-Subject"
assert_contains "${NGINX_DIR}/conf.d/transform.conf" "X-Auth-Key-Id"
assert_contains "${NGINX_DIR}/conf.d/transform.conf" "X-Auth-Method"
assert_contains "${NGINX_DIR}/conf.d/transform.conf" "X-Auth-Scopes"
assert_contains "${NGINX_DIR}/conf.d/transform.conf" "X-Gateway-Auth"
assert_contains "${NGINX_DIR}/conf.d/transform.conf" 'WWW-Authenticate "ApiKey"'

# njs introspection handler parses the JSON body and enforces 401.
assert_contains "${NGINX_DIR}/njs/introspect.js" "JSON.parse"
assert_contains "${NGINX_DIR}/njs/introspect.js" "r.return(401)"
assert_contains "${NGINX_DIR}/njs/introspect.js" "gw_gateway_auth"
assert_contains "${NGINX_DIR}/njs/introspect.js" "r.subrequest(\"/_auth_introspect\""

# Introspection upstream: POST, Basic (env substituted), cache behaviour.
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" "location = /_auth_introspect"
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" "proxy_method POST"
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" 'Authorization "Basic ${INTROSPECTION_BASIC_AUTH}"'
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" 'set $gw_shared_secret "${GATEWAY_SHARED_SECRET}"'
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" 'proxy_cache_key "introspect:$http_x_api_key"'
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" "proxy_cache_lock on"
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" "proxy_cache_valid 200"
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" "proxy_cache_use_stale"
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" "X-API-Key"

# Template must not have been rendered in-place (placeholders still present).
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" '${INTROSPECTION_BASIC_AUTH}'
assert_contains "${NGINX_DIR}/conf.d/auth_request.conf" '${GATEWAY_SHARED_SECRET}'

echo "OK: static assertions passed"

echo "== nginx -t =="
if command -v nginx >/dev/null 2>&1 && nginx -V 2>&1 | grep -q "http_js_module"; then
    TMP="$(mktemp -d)"
    trap 'rm -rf "${TMP}"' EXIT
    mkdir -p "${TMP}/conf.d" "${TMP}/njs"
    cp "${NGINX_DIR}/nginx.conf" "${TMP}/nginx.conf"
    cp "${NGINX_DIR}/njs/introspect.js" "${TMP}/njs/introspect.js"
    for f in identity transform upstreams auth_request; do
        cp "${NGINX_DIR}/conf.d/${f}.conf" "${TMP}/conf.d/${f}.conf"
    done
    # Render the env-substituted template with test values.
    sed -i 's#${GATEWAY_SHARED_SECRET}#test-gateway-secret#g; s#${INTROSPECTION_BASIC_AUTH}#dGVzdDp0ZXN0#g' "${TMP}/conf.d/auth_request.conf"
    # Point absolute includes/paths at the temp prefix and make runtime paths
    # writable. `resolve` requires nginx >= 1.27.3; fall back to static servers
    # for older builds purely for syntax validation.
    sed -i "s#/etc/nginx/conf.d#${TMP}/conf.d#g; s#/etc/nginx/njs/introspect.js#${TMP}/njs/introspect.js#g" "${TMP}/nginx.conf" "${TMP}/conf.d/identity.conf"
    sed -i "s#/var/cache/nginx/introspect#/tmp/nx-cache#g; s#/var/log/nginx/error.log#/tmp/nx-error.log#g; s#/var/log/nginx/access.log#/tmp/nx-access.log#g; s#/var/run/nginx.pid#/tmp/nx.pid#g" "${TMP}/nginx.conf"
    if ! nginx -t -c "${TMP}/nginx.conf" -p "${TMP}" >/tmp/nx-native.out 2>&1; then
        sed -i "s# resolve;#;#g; s#identity:8100#127.0.0.1:8100#g; s#api:8000#127.0.0.1:8000#g" "${TMP}/conf.d/upstreams.conf"
        nginx -t -c "${TMP}/nginx.conf" -p "${TMP}"
    else
        cat /tmp/nx-native.out
    fi
    echo "OK: nginx -t (native) passed"
elif command -v docker >/dev/null 2>&1 && \
     { docker image inspect "${NGINX_TEST_IMAGE}" >/dev/null 2>&1 || [ "${NGINX_TEST_PULL:-0}" = "1" ]; }; then
    # This runs the real image entrypoint, which envsubst-renders the template
    # exactly as production does, then validates with `nginx -t`.
    docker run --rm \
        -e GATEWAY_SHARED_SECRET=test-gateway-secret \
        -e INTROSPECTION_BASIC_AUTH=dGVzdDp0ZXN0 \
        -v "${NGINX_DIR}/nginx.conf:/etc/nginx/nginx.conf:ro" \
        -v "${NGINX_DIR}/conf.d/identity.conf:/etc/nginx/conf.d/identity.conf:ro" \
        -v "${NGINX_DIR}/conf.d/transform.conf:/etc/nginx/conf.d/transform.conf:ro" \
        -v "${NGINX_DIR}/conf.d/upstreams.conf:/etc/nginx/conf.d/upstreams.conf:ro" \
        -v "${NGINX_DIR}/njs/introspect.js:/etc/nginx/njs/introspect.js:ro" \
        -v "${NGINX_DIR}/conf.d/auth_request.conf:/etc/nginx/templates/auth_request.conf.template:ro" \
        "${NGINX_TEST_IMAGE}" nginx -t
    echo "OK: nginx -t (docker ${NGINX_TEST_IMAGE}) passed"
else
    echo "SKIP: nginx binary and ${NGINX_TEST_IMAGE} image unavailable;"
    echo "      static assertions are the only validation performed here."
    echo "      Set NGINX_TEST_PULL=1 to pull the image and run nginx -t."
fi
