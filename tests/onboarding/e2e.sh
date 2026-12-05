#!/usr/bin/env bash
# End-to-end check of guided setup, run without a terminal.
#
# Usage: tests/onboarding/e2e.sh <bin-dir> <keychain|bitwarden>
#
# <bin-dir> holds keylatch, keylatchd and harness/claude (tests/onboarding/
# fakeharness, which stands in for the Claude Code binary), plus bw (tests/fakes/bw)
# for the bitwarden vault. Keep it outside the system temporary directory:
# keylatch refuses to start a background gateway from there.
#
# The script
#   1. sets the vault up and stores a throwaway key for a registry provider
#      (a canary, no connection test, nothing leaves the machine),
#   2. runs the whole setup command with the flags a script would use,
#   3. makes the try request: a command run through keylatch that must see a
#      placeholder in the provider's key variable and never the canary,
#   4. runs the wrapped harness and checks keylatch classifies it as an agent,
#   5. fails when steps 1 to 4 take longer than 90 seconds.
#
# It changes the current user's keylatch state, so run it on a throwaway
# account or runner.
set -euo pipefail

bin=${1:?usage: e2e.sh <bin-dir> <keychain|bitwarden>}
vault=${2:?usage: e2e.sh <bin-dir> <keychain|bitwarden>}
limit=90
canary="canary-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
work=$(mktemp -d)
daemon=""
cleanup() {
  [[ -z $daemon ]] || kill "$daemon" 2>/dev/null || true
  # Setup started a background gateway; stop it so a later run starts clean.
  "$KEYLATCH_BIN" gateway down >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

ext=""
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) ext=".exe" ;; esac
export KEYLATCH_BIN="$bin/keylatch$ext"
export PATH="$bin:$bin/harness:$PATH"
[[ -x $KEYLATCH_BIN ]] || { echo "FAIL: $KEYLATCH_BIN is not an executable" >&2; exit 1; }

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

case "$vault" in
keychain) ;;
bitwarden)
  # The fake bw answers from a state file. keylatch signs in and unlocks it
  # itself from these three files, as it does for a headless Bitwarden vault.
  export FAKE_BW_STATE="$work/bw-state.json"
  export FAKE_BW_SEED="$work/bw-seed.json"
  printf '{"client_id":"user.fake","client_secret":"%s","password":"%s","items":[]}' "$canary-secret" "$canary-password" >"$FAKE_BW_SEED"
  printf '%s' "user.fake" >"$work/bw-id"
  printf '%s' "$canary-secret" >"$work/bw-secret"
  printf '%s' "$canary-password" >"$work/bw-password"
  chmod 600 "$work"/bw-*
  export KEYLATCH_BW_CLIENTID_FILE="$work/bw-id" KEYLATCH_BW_CLIENTSECRET_FILE="$work/bw-secret" KEYLATCH_BW_PASSWORD_FILE="$work/bw-password"
  ;;
*) fail "unknown vault $vault" ;;
esac

# A scratch configuration directory keeps the run away from the account's own
# keylatch files. The key itself lives in the vault the run sets up.
cfg="$work/config"
mkdir -m 700 "$cfg"
if [[ -n $ext ]]; then cfg=$(cygpath -m "$cfg"); fi
export KEYLATCH_CONFIG_DIR="$cfg"

start=$SECONDS
# kl runs keylatch with stderr kept for the log and stdout for the result.
kl() { "$KEYLATCH_BIN" "$@"; }

echo "== set up the vault"
kl setup --vault "$vault" --broker=no --yes >"$work/vault.out" 2>"$work/vault.err" || { cat "$work/vault.err" >&2; fail "setup --vault $vault failed"; }

echo "== store a throwaway key for the stub provider"
printf '%s' "$canary" | kl connection add openai --non-interactive --no-test -f api_key=@- >/dev/null || fail "connection add failed"

# A process outside any agent is denied by the default policy, and the command
# that lifts that (keylatch policy allow --as host) needs a person at a
# terminal. The same document, written directly, lets the try request run.
mkdir "$cfg/policy.d"
printf '{"schema_version": 2, "connection": "openai", "default": "deny", "callers": {"host": {"allow": true}}}\n' >"$cfg/policy.d/openai.json"
chmod 700 "$cfg/policy.d" && chmod 600 "$cfg/policy.d/openai.json"

echo "== keylatch setup --vault $vault --connect openai --agents claude-code --broker=no --yes"
kl setup --vault "$vault" --connect openai --agents claude-code --broker=no --yes >"$work/setup.out" 2>"$work/setup.err" || { cat "$work/setup.err" >&2; fail "setup failed"; }
cat "$work/setup.err"
tail -n 1 "$work/setup.err" | jq -e '.ok == true and ([.steps[] | select(.id == "vault" or .id == "connect" or .id == "agents") | .status] | all(. == "done"))' >/dev/null ||
  { fail "setup did not finish the vault, connect and agents steps"; }
grep -qF "keylatch run openai --" "$work/setup.err" || fail "setup did not print the try command"

# keylatch starts its background daemon through the terminal user interface,
# which needs a terminal. A script starts keylatchd itself, as a service would.
echo "== start keylatchd"
"$bin/keylatchd$ext" >"$work/keylatchd.log" 2>&1 &
daemon=$!
for _ in $(seq 1 50); do
  curl -sf http://127.0.0.1:7890/health >/dev/null && break
  sleep 0.2
done
curl -sf http://127.0.0.1:7890/health >/dev/null || { tail -n 20 "$work/keylatchd.log" >&2; fail "keylatchd did not answer on 127.0.0.1:7890"; }

echo "== try request"
seen=$(kl run openai --allow claude -- claude env OPENAI_API_KEY) || fail "the try request failed"
[[ -n $seen ]] || fail "the command saw no key at all, so it could not have made the request"
[[ $seen != *"$canary"* ]] || fail "the command saw the real key"
grep -rqF "$canary" "$work/setup.out" "$work/setup.err" "$work/vault.out" "$work/vault.err" && fail "setup printed the key"

# agent_session prints whether keylatch classifies the process that asks it
# as an agent session, and which harness it names.
is_agent() {
  jq -e '.agent_session.detected == true and .agent_session.harness == "claude-code"' <<<"$1" >/dev/null
}

echo "== harness session"
session=$(CLAUDECODE=1 CLAUDE_CODE_ENTRYPOINT=cli claude agent)
is_agent "$session" || { echo "$session" >&2; fail "a process with the harness's environment was not classified as an agent"; }
plain=$(env -u CLAUDECODE -u CLAUDE_CODE_ENTRYPOINT claude agent)
! is_agent "$plain" || fail "a plain process was classified as an agent"

# The wrapper setup installed starts the real harness through keylatch, which
# asks for a terminal. Windows has no pseudo-terminal to give it.
if [[ -z $ext ]]; then
  echo "== wrapped harness"
  wrapped=$(PATH="$HOME/.local/bin:$PATH" python3 -c 'import pty, sys; sys.exit(pty.spawn(["claude", "agent"]) >> 8)' | tr -d '\r')
  is_agent "$wrapped" || { echo "$wrapped" >&2; fail "the wrapped harness was not classified as an agent"; }
fi

elapsed=$((SECONDS - start))
echo "setup, try request and agent check took ${elapsed}s (limit ${limit}s)"
((elapsed <= limit)) || fail "took ${elapsed}s, over the ${limit}s limit"
echo "PASS"
