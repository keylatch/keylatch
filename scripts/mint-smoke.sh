#!/usr/bin/env bash
# Runs a command with a minted contents:read installation token for the one test
# repository, using the given keylatch binary, and checks the scope and that the
# token is revoked when the command exits. Run it only on
# an ephemeral CI runner: it writes the operator's config file and a throwaway
# vault, and it needs real GitHub App credentials in the environment:
#
#   MINT_SMOKE_APP_ID            the App's ID
#   MINT_SMOKE_INSTALLATION_ID   the installation on the test repository's owner
#   MINT_SMOKE_PRIVATE_KEY       the App's private key (PEM)
#   MINT_SMOKE_REPO              owner/name of the one test repository
#
# The token is never printed.
set -euo pipefail

bin="${1:?usage: mint-smoke.sh <path to keylatch>}"
app_id="${MINT_SMOKE_APP_ID:?}"
installation_id="${MINT_SMOKE_INSTALLATION_ID:?}"
private_key="${MINT_SMOKE_PRIVATE_KEY:?}"
repo="${MINT_SMOKE_REPO:?}"
owner="$(printf '%s' "${repo%%/*}" | tr '[:upper:]' '[:lower:]')"
connection=github-app

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash "$here/ci-operator-config.sh"
config="$HOME/.config/keylatch/config.json"
[[ "$(uname -s)" == Darwin ]] && config="$HOME/.keylatch/config.json"

# The mint policy lives in the operator's config file and nowhere else.
tmp="$(mktemp)"
jq --arg c "$connection" --arg repo "$repo" \
  '.connections[$c].mint.github_app = {callers: ["human", "service", "host"], allow_repos: [$repo], permission_ceiling: {contents: "read"}, max_ttl: 600}' \
  "$config" >"$tmp"
mv "$tmp" "$config"
chmod 600 "$config"

# The smoke runs on a throwaway file vault, which opens only with the explicit opt-in.
export KEYLATCH_ALLOW_UNSUPPORTED_BACKEND=file
"$bin" setup vault file >/dev/null
printf '%s' "$private_key" | "$bin" connection add "$connection" --non-interactive --no-test \
  -f private_key=@- -f "app_id=$app_id" -f "installation_$owner=$installation_id" >/dev/null

fail() { echo "mint-smoke: $*" >&2; exit 1; }

# The minted runtime gives the child a contents:read installation token for the
# one repository in GH_TOKEN and revokes it when the child exits. The child
# prints only the repositories the token reaches and the token's prefix class,
# never the token. A marker file records the token's hash for the revocation check.
marker="$(mktemp)"
trap 'rm -f "$marker"' EXIT
# shellcheck disable=SC2016 # the child shell expands its own variables
reached="$("$bin" run "$connection" --runtime minted --repo "$repo" --permission contents=read -- sh -c '
  [ -n "$GH_TOKEN" ] || { echo "empty token" >&2; exit 3; }
  printf "%s" "$GH_TOKEN" > "$1"
  curl -sS -H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github+json" https://api.github.com/installation/repositories
' sh "$marker")" || fail "the minted run failed"

[[ "$(jq -r '[.repositories[].full_name] | join(",")' <<<"$reached")" == "$repo" ]] || fail "the token reaches more than $repo"

# After the command exited the token must be revoked.
status="$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(cat "$marker")" -H "Accept: application/vnd.github+json" https://api.github.com/installation/repositories)"
[[ "$status" == 401 ]] || fail "the token still works after the run ended (HTTP $status)"

echo "mint-smoke: a minted contents:read token reached only $repo and was revoked when the run ended"
