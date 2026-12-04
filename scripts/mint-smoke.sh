#!/usr/bin/env bash
# Runs gh against a GitHub App connection through keylatchd, using the given
# keylatch and keylatchd binaries, and checks that the minted contents:read
# installation token reaches only the one test repository and that the child
# holds a placeholder, never the token. Run it only on an ephemeral CI runner:
# it writes the operator's config file and a throwaway vault, and it needs real
# GitHub App credentials in the environment:
#
#   MINT_SMOKE_APP_ID            the App's ID
#   MINT_SMOKE_INSTALLATION_ID   the installation on the test repository's owner
#   MINT_SMOKE_PRIVATE_KEY       the App's private key (PEM)
#   MINT_SMOKE_REPO              owner/name of the one test repository
#
# The token is never printed.
set -euo pipefail

usage="usage: mint-smoke.sh <path to keylatch> <path to keylatchd>"
bin="${1:?$usage}"
daemon="${2:?$usage}"
app_id="${MINT_SMOKE_APP_ID:?}"
installation_id="${MINT_SMOKE_INSTALLATION_ID:?}"
private_key="${MINT_SMOKE_PRIVATE_KEY:?}"
repo="${MINT_SMOKE_REPO:?}"
owner="$(printf '%s' "${repo%%/*}" | tr '[:upper:]' '[:lower:]')"
connection=github-app

fail() { echo "mint-smoke: $*" >&2; exit 1; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash "$here/ci-operator-config.sh"
config="$HOME/.config/keylatch/config.json"
[[ "$(uname -s)" == Darwin ]] && config="$HOME/.keylatch/config.json"
config_dir="$(dirname "$config")"

# The mint policy lives in the operator's config file and nowhere else. The
# child reaches GitHub through keylatchd's proxy, so the policy also names the
# callers that may hold the placeholder.
tmp="$(mktemp)"
jq --arg c "$connection" --arg repo "$repo" \
  '.allow_unverified_session = true
   | .connections[$c].mint.github_app = {callers: ["human", "service", "host"], placeholder_callers: ["human", "service", "host"], allow_repos: [$repo], permission_ceiling: {contents: "read"}, max_ttl: 600}' \
  "$config" >"$tmp"
mv "$tmp" "$config"
chmod 600 "$config"

# A job has no terminal, so keylatch classifies it as host. The default policy
# admits only a person at a terminal; this document admits host as well.
mkdir -p "$config_dir/policy.d"
chmod 700 "$config_dir/policy.d"
printf '{"schema_version":2,"connection":"%s","default":"deny","callers":{"human":{"allow":true},"host":{"allow":true}}}\n' \
  "$connection" >"$config_dir/policy.d/$connection.json"
chmod 600 "$config_dir/policy.d/$connection.json"

"$bin" setup vault file >/dev/null
printf '%s' "$private_key" | "$bin" connection add "$connection" --non-interactive --no-test \
  -f private_key=@- -f "app_id=$app_id" -f "installation_$owner=$installation_id" >/dev/null

# keylatchd mints the token when the child's first request needs it, and its
# proxy puts the token in place of the placeholder the child holds.
run_dir="$(mktemp -d)"
export XDG_RUNTIME_DIR="$run_dir"
log="$run_dir/keylatchd.log"
"$daemon" serve --keylatch-bin "$bin" >"$log" 2>&1 &
daemon_pid=$!
trap 'kill "$daemon_pid" 2>/dev/null || true; rm -rf "$run_dir"' EXIT
sock="$run_dir/keylatch/keylatchd.sock"
for _ in $(seq 1 180); do
  [[ -S "$sock" ]] && break
  kill -0 "$daemon_pid" 2>/dev/null || { cat "$log" >&2; fail "keylatchd exited before it was ready"; }
  sleep 0.25
done
[[ -S "$sock" ]] || { cat "$log" >&2; fail "keylatchd was not ready in time"; }

# The child checks that GH_TOKEN is not a GitHub token, then lists the
# repositories the minted token reaches.
# shellcheck disable=SC2016 # the child shell expands its own variables
reached="$("$bin" run "$connection" --no-daemon-start -- sh -c '
  [ -n "$GH_TOKEN" ] || { echo "empty GH_TOKEN" >&2; exit 3; }
  case "$GH_TOKEN" in gh?_*) echo "the child holds a GitHub token, not a placeholder" >&2; exit 4 ;; esac
  gh api installation/repositories --jq ".repositories[].full_name"
')" || { cat "$log" >&2; fail "the run failed"; }

reached="$(printf '%s\n' "$reached" | tr '[:upper:]' '[:lower:]' | paste -sd, -)"
want="$(printf '%s' "$repo" | tr '[:upper:]' '[:lower:]')"
[[ "$reached" == "$want" ]] || fail "the token reaches $reached, not only $repo"

echo "mint-smoke: a minted contents:read token reached only $repo, and the child held only a placeholder"
