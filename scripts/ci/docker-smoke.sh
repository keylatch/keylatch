#!/usr/bin/env bash
# docker-smoke.sh — end-to-end smoke test of the gateway container image.
#
# Starts the compose recipe in examples/docker with the fake bw from
# tests/fakes/bw and canary values only, in the order docs/guides/docker.md
# gives: set up and connect a provider with `docker compose run`, start the
# gateway, wait for its health check to report healthy, issue a session token
# with `docker compose exec`, and call a stub provider through the gateway
# from a second container. It checks that:
#   - the container reports healthy;
#   - the stub received the canary key (it answers 200 only for that key);
#   - neither the response nor any container log contains a canary;
#   - a caller outside the allowlist is refused;
#   - with an allowlist that leaves out the gateway's own address, the
#     container still reports healthy, and any other request from that
#     address is refused;
#   - the state volume contains no canary value and no bw session.
#
# Usage: bash scripts/ci/docker-smoke.sh
#   KEYLATCH_IMAGE  image under test (default keylatch:dev; build it first
#                   with `docker build -t keylatch:dev .`)
#   KEEP_SMOKE=1    leave the containers, volume and temp dir for debugging
#   SMOKE_ONBOARDING_BUDGET  seconds the first-run steps may take, from
#                   `docker compose run ... setup` to the first successful
#                   request through the gateway; unset for no limit
#
# Needs docker with compose, go, openssl and python3. No real secret is used
# and nothing is published to the host.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export KEYLATCH_IMAGE="${KEYLATCH_IMAGE:-keylatch:dev}"
# The recipe requires a release tag; the overlay replaces the image anyway.
export KEYLATCH_VERSION="smoke"
PROJECT="keylatch-smoke"
HELPER_IMAGE="docker.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
CLIENT_IMAGE="docker.io/curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69"
export STUB_IMAGE="docker.io/library/nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"

log() { printf '==> %s\n' "$*"; }
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

for tool in docker go openssl python3; do
  command -v "$tool" >/dev/null || fail "$tool is required"
done
docker compose version >/dev/null 2>&1 || fail "docker compose is required"
docker image inspect "$KEYLATCH_IMAGE" >/dev/null 2>&1 ||
  fail "image $KEYLATCH_IMAGE not found; build it with: docker build -t keylatch:dev ."

SMOKE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/keylatch-smoke.XXXXXX")"
export SMOKE_DIR

# Overlays added after the first run, for the narrowed allowlist check.
EXTRA_FILES=()
dc() {
  docker compose -p "$PROJECT" \
    -f "$REPO_ROOT/examples/docker/compose.yaml" \
    -f "$REPO_ROOT/tests/fakes/bw/compose.smoke.yaml" \
    ${EXTRA_FILES[@]+"${EXTRA_FILES[@]}"} "$@"
}

cleanup() {
  local status=$?
  if [[ "${KEEP_SMOKE:-}" == 1 ]]; then
    log "KEEP_SMOKE=1: leaving project $PROJECT and $SMOKE_DIR"
    exit "$status"
  fi
  if [[ $status -ne 0 ]]; then
    # Logs only ever hold canaries; print them to help a failed run.
    dc logs --no-color 2>/dev/null | tail -n 60 || true
  fi
  dc down -v --remove-orphans >/dev/null 2>&1 || true
  # Files chowned to the container user may need the container to remove.
  docker run --rm -v "$SMOKE_DIR:/s:z" "$HELPER_IMAGE" rm -rf /s/secrets /s/fakebw >/dev/null 2>&1 || true
  rm -rf "$SMOKE_DIR"
  exit "$status"
}
trap cleanup EXIT

# --- canaries --------------------------------------------------------------
rand() { openssl rand -hex 12; }
CANARY_API_KEY="KEYLATCH_CANARY_SMOKE_API_KEY_$(rand)"
CANARY_CLIENT_ID="user.keylatch-canary-$(rand)"
CANARY_CLIENT_SECRET="KEYLATCH_CANARY_SMOKE_CLIENT_SECRET_$(rand)"
CANARY_PASSWORD="KEYLATCH_CANARY_SMOKE_MASTER_PW_$(rand)"
CANARIES=("$CANARY_API_KEY" "$CANARY_CLIENT_ID" "$CANARY_CLIENT_SECRET" "$CANARY_PASSWORD")

# --- fixtures --------------------------------------------------------------
log "building the fake bw"
(cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$SMOKE_DIR/bw" ./tests/fakes/bw)

mkdir -p "$SMOKE_DIR/public" "$SMOKE_DIR/stub/tls" "$SMOKE_DIR/secrets" "$SMOKE_DIR/fakebw"

cat >"$SMOKE_DIR/public/seed.json" <<EOF
{"client_id":"$CANARY_CLIENT_ID","client_secret":"$CANARY_CLIENT_SECRET","password":"$CANARY_PASSWORD","items":[]}
EOF

log "creating a throwaway CA and a certificate for the stub"
tls="$SMOKE_DIR/stub/tls"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=keylatch smoke CA" \
  -keyout "$tls/ca.key" -out "$tls/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=openrouter.ai" \
  -keyout "$tls/leaf.key" -out "$tls/leaf.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:openrouter.ai\nextendedKeyUsage=serverAuth\n' >"$tls/ext.cnf"
openssl x509 -req -in "$tls/leaf.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial \
  -days 1 -extfile "$tls/ext.cnf" -out "$tls/leaf.pem" >/dev/null 2>&1
cp "$tls/ca.pem" "$SMOKE_DIR/public/ca.pem"
rm -f "$tls/ca.key" "$tls/leaf.csr"

# The stub answers 200 only when it receives the canary key, and never
# echoes the key back.
cat >"$SMOKE_DIR/stub/nginx.conf" <<EOF
events {}
http {
  access_log /dev/stdout;
  server {
    listen 443 ssl;
    server_name openrouter.ai;
    ssl_certificate /etc/nginx/tls/leaf.pem;
    ssl_certificate_key /etc/nginx/tls/leaf.key;
    location = /api/v1/models {
      default_type application/json;
      if (\$http_authorization = "Bearer $CANARY_API_KEY") {
        return 200 '{"data":[],"stub":"received-the-expected-key"}';
      }
      return 401 '{"error":"stub: wrong or missing key"}';
    }
    location / { return 404; }
  }
}
EOF

head -c 32 /dev/urandom >"$SMOKE_DIR/secrets/keylatch_age_identity"
printf '%s' "$CANARY_CLIENT_ID" >"$SMOKE_DIR/secrets/bw_clientid"
printf '%s' "$CANARY_CLIENT_SECRET" >"$SMOKE_DIR/secrets/bw_clientsecret"
printf '%s' "$CANARY_PASSWORD" >"$SMOKE_DIR/secrets/bw_password"

# Container user 65532 must own its secrets (mode 0400) and be able to read
# the rest, as docs/guides/docker.md tells users to set up.
chmod 0755 "$SMOKE_DIR" "$SMOKE_DIR/public" "$SMOKE_DIR/stub" "$SMOKE_DIR/stub/tls"
chmod 0644 "$SMOKE_DIR/public/"* "$SMOKE_DIR/stub/nginx.conf" "$tls/"*
chmod 0755 "$SMOKE_DIR/bw"
docker run --rm -v "$SMOKE_DIR/secrets:/s:z" -v "$SMOKE_DIR/fakebw:/f:z" "$HELPER_IMAGE" \
  sh -c 'chown 65532:65532 /s /s/* /f && chmod 0400 /s/* && chmod 0500 /s && chmod 0700 /f'

# pty helper: presence needs a terminal and a typed "yes". This stands in
# for the person at `docker compose exec -it`; it is used by this test only.
cat >"$SMOKE_DIR/pty_yes.py" <<'EOF'
import os, pty, select, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])
out = b""
sent = False
while True:
    r, _, _ = select.select([fd], [], [], 60)
    if not r:
        break
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    out += data
    if not sent and b'Type "yes"' in out:
        os.write(fd, b"yes\n")
        sent = True
_, status = os.waitpid(pid, 0)
sys.stdout.buffer.write(out)
sys.exit(os.waitstatus_to_exitcode(status))
EOF

# --- first run, in the order of docs/guides/docker.md -----------------------
# Pull what the steps below use first, so the clock does not count downloads.
for image in "$CLIENT_IMAGE" "$HELPER_IMAGE" "$STUB_IMAGE"; do
  docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null
done
onboarding_start=$SECONDS

log "starting the stub provider"
dc up -d stub >/dev/null

log "setting up keylatch in the container (bootstrap, keyring, default policy)"
# The gateway signing key and configuration are created by the gateway's own
# start below; running "gateway up" here would block in the foreground.
dc run --rm --no-deps -T keylatch setup --vault bitwarden --broker=no --yes >/dev/null

log "connecting openrouter with docker compose run (value from stdin into the fake vault)"
printf '%s' "$CANARY_API_KEY" | dc run --rm --no-deps -T keylatch connection add openrouter -f api_key=@- >/dev/null ||
  fail "connect failed"

log "starting the gateway and waiting for the health check"
dc up -d keylatch >/dev/null
health=""
for _ in $(seq 1 60); do
  health="$(docker inspect --format '{{.State.Health.Status}}' "$(dc ps -q keylatch)" 2>/dev/null || true)"
  [[ "$health" == healthy ]] && break
  sleep 1
done
[[ "$health" == healthy ]] || fail "the container did not report healthy (last status: ${health:-none})"

log "issuing a session token through docker exec -it"
token_out="$(python3 "$SMOKE_DIR/pty_yes.py" docker compose -p "$PROJECT" \
  -f "$REPO_ROOT/examples/docker/compose.yaml" -f "$REPO_ROOT/tests/fakes/bw/compose.smoke.yaml" \
  exec keylatch /keylatch gateway token create smoke-agent \
  --allow openrouter.models.list --ttl 10m --max-uses 5 2>&1)" || fail "token create failed"
TOKEN="$(printf '%s\n' "$token_out" | tr -d '\r' | sed -n 's/^token: //p')"
[[ -n "$TOKEN" ]] || fail "no session token in the token create output"

NET="${PROJECT}_agents"
call() { # call <ip> <args...>: one request from a container on the agents network
  local ip=$1
  shift
  docker run --rm --network "$NET" --ip "$ip" "$CLIENT_IMAGE" -sS -o /dev/stdout -w '\nHTTP %{http_code}\n' "$@"
}

log "calling the stub through the gateway from a second container"
# The gateway's substitution guard accepts only a loopback Host header or the
# upstream host, so a caller on a container network names the upstream host.
# See docs/guides/docker.md, "Try it".
# The route is the one an OpenAI SDK reaches with its base URL set to
# http://172.30.0.2:7878/sdk/openrouter/api/v1: GET /models.
resp="$(call 172.30.0.20 -H "Authorization: Bearer $TOKEN" -H "Host: openrouter.ai" \
  http://172.30.0.2:7878/sdk/openrouter/api/v1/models)"
grep -q '^HTTP 200$' <<<"$resp" || fail "gateway call did not return 200: $(tail -n 3 <<<"$resp")"
grep -q 'received-the-expected-key' <<<"$resp" || fail "the stub did not receive the canary key"
log "  stub received the canary key: yes"

log "calling without a token is refused"
resp_noauth="$(call 172.30.0.21 -H "Host: openrouter.ai" \
  http://172.30.0.2:7878/sdk/openrouter/api/v1/models)"
grep -q '^HTTP 401$' <<<"$resp_noauth" || fail "a call without a token was not refused: $(tail -n 1 <<<"$resp_noauth")"

log "calling from outside the source allowlist is refused"
resp_out="$(call 172.30.0.100 -H "Authorization: Bearer $TOKEN" http://172.30.0.2:7878/health)"
grep -q '^HTTP 403$' <<<"$resp_out" || fail "a caller outside the allowlist was not refused: $(tail -n 1 <<<"$resp_out")"

elapsed=$((SECONDS - onboarding_start))
log "first run took ${elapsed}s"
if [[ -n "${SMOKE_ONBOARDING_BUDGET:-}" && $elapsed -gt $SMOKE_ONBOARDING_BUDGET ]]; then
  fail "the first run took ${elapsed}s, over the ${SMOKE_ONBOARDING_BUDGET}s budget"
fi

log "narrowing the allowlist to leave out the gateway's own address"
cat >"$SMOKE_DIR/narrow.yaml" <<'NARROW'
services:
  keylatch:
    environment:
      KEYLATCH_GATEWAY_ALLOW_SOURCE: 172.30.0.16/28
NARROW
EXTRA_FILES=(-f "$SMOKE_DIR/narrow.yaml")
dc up -d --force-recreate --no-deps keylatch >/dev/null
health=""
for _ in $(seq 1 60); do
  health="$(docker inspect --format '{{.State.Health.Status}}' "$(dc ps -q keylatch)" 2>/dev/null || true)"
  [[ "$health" == healthy ]] && break
  sleep 1
done
[[ "$health" == healthy ]] ||
  fail "with the gateway's own address left out of the allowlist the container did not report healthy (last status: ${health:-none})"
log "calling the gateway from its own address is refused except for /health"
resp_self="$(docker run --rm --network "container:$(dc ps -q keylatch)" "$CLIENT_IMAGE" -sS -o /dev/stdout -w '\nHTTP %{http_code}\n' \
  -H "Authorization: Bearer $TOKEN" -H "Host: openrouter.ai" \
  http://172.30.0.2:7878/sdk/openrouter/api/v1/models)"
grep -q '^HTTP 403$' <<<"$resp_self" || fail "a request from the gateway's own address outside the allowlist was not refused: $(tail -n 1 <<<"$resp_self")"

log "checking responses and logs for canaries"
# shellcheck disable=SC2034 # read through ${!name} below
logs="$(dc logs --no-color 2>&1)"
for c in "${CANARIES[@]}"; do
  for name in resp resp_noauth resp_out resp_self token_out logs; do
    if grep -qF -- "$c" <<<"${!name}"; then
      fail "a canary value appears in $name"
    fi
  done
done

log "checking the state volume holds no canary and no bw session"
volume="${PROJECT}_keylatch-state"
for c in "${CANARIES[@]}" "fake-session-"; do
  if docker run --rm -v "$volume:/v:ro" "$HELPER_IMAGE" grep -rqF -- "$c" /v; then
    fail "the state volume contains a canary or a bw session"
  fi
done
listing="$(docker run --rm -v "$volume:/v:ro" "$HELPER_IMAGE" find /v -type f)"
printf '%s\n' "$listing" | sed 's/^/    /'

log "PASS: gateway image smoke test"
