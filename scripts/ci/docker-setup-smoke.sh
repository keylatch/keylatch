#!/usr/bin/env bash
# docker-setup-smoke.sh — end-to-end test of `keylatch setup docker`.
#
# Runs the real command on a pseudo-terminal, the way a person would, with the
# fake bw from tests/fakes/bw and a stand-in OpenRouter from
# tests/fakes/openrouter, canary values only. It checks that:
#   - the command reaches "Finished" after a real request through the gateway;
#   - no canary appears in the screen, in any container log, in any process
#     argument seen while it runs, or in any file under the config directory;
#   - the login files in the secrets volume belong to the container user, mode 0400;
#   - a second run asks nothing and finishes again;
#   - `setup docker --agent` and `setup devcontainer` connect running containers, put
#     the pass in a 0600 file of the container's user, change nothing in the project,
#     refuse a container with the Docker socket, and ask nothing when run again.
#
# Usage: bash scripts/ci/docker-setup-smoke.sh
#   KEYLATCH_IMAGE   image under test (default keylatch:dev)
#   SMOKE_PROJECT    name for every Docker resource it creates (default
#                    keylatch-smoke-setup); only resources with this prefix are removed
#   KEEP_SMOKE=1     leave everything for debugging
#   SMOKE_PROBE_IMAGE  image that sends the test request (default: curl)
#   SMOKE_ONBOARDING_BUDGET  seconds the first run may take, with every image
#                   already downloaded; unset for no limit
#
# Needs docker with compose, go, openssl and python3. Nothing is published to the host.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KEYLATCH_IMAGE="${KEYLATCH_IMAGE:-keylatch:dev}"
PROJECT="${SMOKE_PROJECT:-keylatch-smoke-setup}"

log() { printf '==> %s\n' "$*"; }
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

for tool in docker go openssl python3; do
  command -v "$tool" >/dev/null || fail "$tool is required"
done
docker image inspect "$KEYLATCH_IMAGE" >/dev/null 2>&1 ||
  fail "image $KEYLATCH_IMAGE not found; build it with: docker build -t keylatch:dev ."

SMOKE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/keylatch-setup-smoke.XXXXXX")"
CONFIG_DIR="$SMOKE_DIR/config"
COMPOSE=(docker compose --project-name "$PROJECT" --project-directory "$CONFIG_DIR/docker"
  --file "$CONFIG_DIR/docker/compose.yaml" --file "$SMOKE_DIR/extra.yaml")

WATCHER=""
cleanup() {
  local status=$?
  [[ -z "$WATCHER" ]] || kill "$WATCHER" 2>/dev/null || true
  if [[ "${KEEP_SMOKE:-}" == 1 ]]; then
    log "KEEP_SMOKE=1: leaving $PROJECT and $SMOKE_DIR"
    exit "$status"
  fi
  if [[ $status -ne 0 && -f "$CONFIG_DIR/docker/compose.yaml" ]]; then
    "${COMPOSE[@]}" logs --no-color 2>/dev/null | tail -n 40 || true
  fi
  docker rm --force "$PROJECT-agent" "$PROJECT-devc" "$PROJECT-sock" >/dev/null 2>&1 || true
  if [[ -f "$CONFIG_DIR/docker/compose.yaml" ]]; then
    "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  fi
  docker rm --force "$PROJECT-holder" "$PROJECT-stub" >/dev/null 2>&1 || true
  docker volume rm "$PROJECT-secrets" "$PROJECT-tokens" >/dev/null 2>&1 || true
  docker network rm "$PROJECT-upstream" >/dev/null 2>&1 || true
  rm -rf "$SMOKE_DIR"
  exit "$status"
}
trap cleanup EXIT

rand() { openssl rand -hex 12; }
CANARY_API_KEY="KEYLATCH_CANARY_SETUP_API_KEY_$(rand)"
CANARY_CLIENT_ID="user.keylatch-canary-$(rand)"
CANARY_CLIENT_SECRET="KEYLATCH_CANARY_SETUP_CLIENT_SECRET_$(rand)"
CANARY_PASSWORD="KEYLATCH_CANARY_SETUP_MASTER_PW_$(rand)"
CANARIES=("$CANARY_API_KEY" "$CANARY_CLIENT_ID" "$CANARY_CLIENT_SECRET" "$CANARY_PASSWORD")

log "building the fakes and the command"
mkdir -p "$SMOKE_DIR/public" "$SMOKE_DIR/stub" "$SMOKE_DIR/bin" "$SMOKE_DIR/fakebw" "$CONFIG_DIR/docker"
(cd "$REPO_ROOT" &&
  CGO_ENABLED=0 go build -trimpath -o "$SMOKE_DIR/bin/bw" ./tests/fakes/bw &&
  CGO_ENABLED=0 go build -trimpath -o "$SMOKE_DIR/stub/stub" ./tests/fakes/openrouter &&
  go build -trimpath -tags dockersmoke -o "$SMOKE_DIR/bin/keylatch" ./cmd/keylatch)

cat >"$SMOKE_DIR/public/seed.json" <<EOF
{"client_id":"$CANARY_CLIENT_ID","client_secret":"$CANARY_CLIENT_SECRET","password":"$CANARY_PASSWORD","items":[]}
EOF

tls="$SMOKE_DIR/stub/tls"
mkdir -p "$tls"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=keylatch smoke CA" \
  -keyout "$tls/ca.key" -out "$tls/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=openrouter.ai" -keyout "$tls/leaf.key" -out "$tls/leaf.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:openrouter.ai\nextendedKeyUsage=serverAuth\n' >"$tls/ext.cnf"
openssl x509 -req -in "$tls/leaf.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial \
  -days 1 -extfile "$tls/ext.cnf" -out "$tls/leaf.pem" >/dev/null 2>&1
cp "$tls/ca.pem" "$SMOKE_DIR/public/ca.pem"
rm -f "$tls/ca.key" "$tls/leaf.csr"
chmod -R a+rX "$SMOKE_DIR/public" "$SMOKE_DIR/stub" "$SMOKE_DIR/bin"
chmod 0777 "$SMOKE_DIR/fakebw"

log "starting the stand-in provider on its own network"
docker network create --subnet 198.18.0.0/24 "$PROJECT-upstream" >/dev/null
docker run --detach --name "$PROJECT-stub" --network "$PROJECT-upstream" --ip 198.18.0.10 \
  --user 0:0 --entrypoint /stub/stub --env STUB_KEY="$CANARY_API_KEY" --env STUB_TLS=/stub/tls \
  --volume "$SMOKE_DIR/stub:/stub:ro,z" "$KEYLATCH_IMAGE" >/dev/null

# Another compose file, given to the test binary only (it is built with the
# dockersmoke tag; a release has no way to take one): the fake bw replaces the
# real one and the provider's name points at the stand-in.
cat >"$SMOKE_DIR/extra.yaml" <<EOF
services:
  keylatch:
    restart: "no"
    environment:
      FAKE_BW_STATE: /fakebw/state.json
      FAKE_BW_SEED: /smoke/seed.json
      SSL_CERT_FILE: /smoke/ca.pem
    volumes:
      - $SMOKE_DIR/bin/bw:/usr/local/bin/bw:ro,z
      - $SMOKE_DIR/public:/smoke:ro,z
      - $SMOKE_DIR/fakebw:/fakebw:z
    extra_hosts:
      - "openrouter.ai:198.18.0.10"
    networks:
      upstream:
        ipv4_address: 198.18.0.2
networks:
  upstream:
    name: $PROJECT-upstream
    external: true
EOF

# Types what a person types. A line that is not a prompt of the command fails the run.
cat >"$SMOKE_DIR/drive.py" <<'EOF'
import json, os, pty, select, signal, sys, time

answers = json.loads(sys.argv[1])  # [[prompt text, typed text], ...]
cmd = sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)
out, i, deadline = b"", 0, time.time() + 240
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 5)
    if r:
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        out += data
    if i < len(answers) and answers[i][0].encode() in out:
        # A person cannot type before the prompt has switched the echo off.
        time.sleep(0.4)
        os.write(fd, (answers[i][1] + "\n").encode())
        out = out.replace(answers[i][0].encode(), b"<asked>", 1)
        i += 1
if time.time() >= deadline:
    os.kill(pid, signal.SIGKILL)
    sys.stderr.write("timed out; the screen ended with: %r\n" % out[-400:])
_, status = os.waitpid(pid, 0)
sys.stdout.buffer.write(out)
sys.stderr.write("answered %d of %d prompts\n" % (i, len(answers)))
sys.exit(os.waitstatus_to_exitcode(status) or (0 if i == len(answers) else 3))
EOF

# A second shell watches for a secret in any process argument while the command runs.
printf '%s\n' "${CANARIES[@]}" >"$SMOKE_DIR/canaries.txt"
chmod 0600 "$SMOKE_DIR/canaries.txt"
(
  while [[ -d "$SMOKE_DIR" && ! -f "$SMOKE_DIR/done" ]]; do
    ps -eo args= | grep -F -f "$SMOKE_DIR/canaries.txt" | grep -v -F "drive.py" >>"$SMOKE_DIR/seen-args.txt" || true
    sleep 0.05
  done
) &
WATCHER=$!

run_setup() { run_keylatch "$1" setup docker; }

run_keylatch() {
  local answers=$1
  shift
  env TERM=xterm KEYLATCH_CONFIG_DIR="$CONFIG_DIR" KEYLATCH_SMOKE_PROJECT="$PROJECT" \
    KEYLATCH_SMOKE_IMAGE="$KEYLATCH_IMAGE" KEYLATCH_SMOKE_COMPOSE="$SMOKE_DIR/extra.yaml" \
    ${SMOKE_PROBE_IMAGE:+KEYLATCH_SMOKE_PROBE_IMAGE="$SMOKE_PROBE_IMAGE"} \
    python3 -I "$SMOKE_DIR/drive.py" "$answers" "$SMOKE_DIR/bin/keylatch" "$@"
}

PROBE_IMAGE="${SMOKE_PROBE_IMAGE:-docker.io/curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69}"
docker image inspect "$PROBE_IMAGE" >/dev/null 2>&1 || docker pull -q "$PROBE_IMAGE" >/dev/null

log "first run"
started=$SECONDS
first="$(run_setup "$(python3 -I -c '
import json, sys
c = sys.argv[1:]
print(json.dumps([
  ["Choose [1]: ", "2"],
  ["client_id: ", c[1]], ["client_secret: ", c[2]], ["Password: ", c[3]],
  ["OpenRouter key. It stays hidden: ", c[0]],
  ["Type \"yes\"", "yes"],
]))' "${CANARIES[@]}")")" || {
  printf '%s\n' "$first" | sed 's/\r$//' >&2
  fail "the first run did not finish"
}
elapsed=$((SECONDS - started))
log "first run took ${elapsed}s"
if [[ -n "${SMOKE_ONBOARDING_BUDGET:-}" && $elapsed -gt $SMOKE_ONBOARDING_BUDGET ]]; then
  fail "the first run took ${elapsed}s, over the ${SMOKE_ONBOARDING_BUDGET}s budget"
fi
printf '%s\n' "$first" | sed 's/\r$//' | sed 's/^/    /'
grep -q 'Finished' <<<"$first" || fail "no Finished on the first screen"
grep -q 'A test request to OpenRouter worked' <<<"$first" || fail "no proof line on the first screen"

log "second run asks nothing"
second="$(run_setup '[]')" || {
  printf '%s\n' "$second" | sed 's/\r$//' >&2
  fail "the second run did not finish"
}
grep -q 'Finished' <<<"$second" || fail "no Finished on the second screen"
grep -q 'Choose \[1\]' <<<"$second" && fail "the second run asked a question"

log "connecting a running container, and a dev container, and refusing one with the Docker socket"
PROBE_USER=curl_user
start_box() {
  local name=$1
  shift
  docker run --detach --name "$name" --user "$PROBE_USER" --entrypoint sleep "$@" "$PROBE_IMAGE" 3600 >/dev/null
}
mkdir -p "$SMOKE_DIR/proj"
echo "package main" >"$SMOKE_DIR/proj/main.go"
proj_before="$(cd "$SMOKE_DIR/proj" && find . -type f -exec sha256sum {} + | sort)"
start_box "$PROJECT-agent"
start_box "$PROJECT-devc" --label "devcontainer.local_folder=$SMOKE_DIR/proj"
start_box "$PROJECT-sock" --volume /var/run/docker.sock:/var/run/docker.sock

# Each container gets its own pass, so each first connection asks for approval.
approve='[["Type \"yes\"", "yes"]]'
agent_out="$(run_keylatch "$approve" setup docker --agent "$PROJECT-agent")" || {
  printf '%s\n' "$agent_out" | sed 's/\r$//' >&2
  fail "setup docker --agent did not finish"
}
grep -q 'Finished' <<<"$agent_out" || fail "no Finished for --agent"
grep -q 'A test request from inside the container worked' <<<"$agent_out" || fail "no proof line for --agent"

dev_out="$(cd "$SMOKE_DIR/proj" && run_keylatch "$approve" setup devcontainer)" || {
  printf '%s\n' "$dev_out" | sed 's/\r$//' >&2
  fail "setup devcontainer did not finish"
}
grep -q 'Finished' <<<"$dev_out" || fail "no Finished for the dev container"
[[ "$(cd "$SMOKE_DIR/proj" && find . -type f -exec sha256sum {} + | sort)" == "$proj_before" ]] || fail "the project changed"

for box in "$PROJECT-agent" "$PROJECT-devc"; do
  [[ "$(docker exec "$box" stat -c '%a %U' "/home/$PROBE_USER/.config/keylatch/token")" == "600 $PROBE_USER" ]] ||
    fail "$box: the token file is not 0600 and the container user's"
  docker exec "$box" grep -q '^# >>> keylatch >>>$' "/home/$PROBE_USER/.profile" || fail "$box: no marked block"
done

again="$(run_keylatch '[]' setup docker --agent "$PROJECT-agent")" || fail "setup docker --agent did not finish a second time"
grep -q 'Choose \[1\]\|Let this container' <<<"$again" && fail "the second --agent run asked a question"

if sock_out="$(run_keylatch '[]' setup docker --agent "$PROJECT-sock")"; then
  fail "a container with the Docker socket was connected"
fi
grep -q 'This container controls Docker' <<<"$sock_out" || fail "no refusal for the Docker socket"
docker inspect --format '{{json .NetworkSettings.Networks}}' "$PROJECT-sock" | grep -q "${PROJECT}_agents" &&
  fail "the refused container was joined to the network"

touch "$SMOKE_DIR/done"
wait "$WATCHER" || true
[[ ! -s "$SMOKE_DIR/seen-args.txt" ]] || fail "a secret appeared in a process argument"

log "checking the screens, the logs and the config directory for canaries"
logs="$("${COMPOSE[@]}" logs --no-color 2>&1)"
for c in "${CANARIES[@]}"; do
  for name in first second logs; do
    grep -qF -- "$c" <<<"${!name}" && fail "a canary appears in $name"
  done
  grep -rqF -- "$c" "$CONFIG_DIR/docker" "$CONFIG_DIR" 2>/dev/null && fail "a canary is in a file under the config directory"
done

log "checking the owner and mode of the login files and the read-only mount"
docker create --name "$PROJECT-holder" --volume "$PROJECT-secrets:/s" "$KEYLATCH_IMAGE" >/dev/null
docker cp "$PROJECT-holder:/s/." - | python3 -I -c '
import sys, tarfile
names = set()
for m in tarfile.open(fileobj=sys.stdin.buffer, mode="r|"):
    if not m.isfile():
        continue
    names.add(m.name.lstrip("./"))
    if (m.uid, m.gid, m.mode & 0o777) != (65532, 65532, 0o400):
        sys.exit("%s is %d:%d mode %o, want 65532:65532 mode 400" % (m.name, m.uid, m.gid, m.mode & 0o777))
for need in ("keylatch_age_identity", "bw_clientid", "bw_clientsecret", "bw_password", "ready"):
    if need not in names:
        sys.exit("missing " + need)
' || fail "the login files are not owned by the container user with mode 0400"
docker rm --force "$PROJECT-holder" >/dev/null
docker inspect --format '{{range .Mounts}}{{.Name}} {{.Destination}} {{.RW}}{{"\n"}}{{end}}' "$("${COMPOSE[@]}" ps -q keylatch)" |
  grep -q "^$PROJECT-secrets /run/secrets false$" || fail "the secrets volume is not mounted read-only in the gateway container"

log "PASS: setup docker smoke test"
