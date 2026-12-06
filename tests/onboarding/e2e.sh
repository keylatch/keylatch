#!/usr/bin/env bash
# End-to-end check of guided setup, run without a terminal.
#
# Usage: tests/onboarding/e2e.sh <bin-dir> <keychain|bitwarden>
#
# <bin-dir> holds keylatch, keylatchd and harness/claude (tests/onboarding/
# fakeharness, which stands in for the Claude Code binary), plus bw (tests/fakes/bw)
# for the bitwarden vault. Keep it outside the system temporary directory:
# keylatch refuses to start a background gateway from there, and refuses to
# write a launcher for a binary that sits in one. The directory and the files in
# it must not be writable by other users.
#
# What it does, against a stub provider:
#   1. keylatch setup --vault <vault> --broker=no --yes, and checks its result.
#   2. Stores a canary key for the registry provider openai with --no-test. The
#      stub is this stored connection: setup's own connect step tests the key
#      with the provider before it stores it, and the product has no way to
#      point that call at a local server, so the step is exercised only up to
#      the point where setup finds the connection in place.
#   3. keylatch setup --vault <vault> --connect openai --agents claude-code
#      --broker=no --yes, the command a script runs, and checks its result.
#   4. Lets commands you run yourself use the connection. The result of step 3
#      holds the command that does it. On Linux this script runs that command
#      on a pseudo-terminal and types the presence answer, as a person would.
#      macOS and Windows have no terminal this script can drive, so it writes
#      the same policy document the command writes.
#   5. Runs the try command setup printed, with the provider's own command
#      replaced by the fake harness, so nothing leaves the machine. The command
#      must see a placeholder or nothing in the key variable, never the canary.
#   6. Checks that keylatch classifies the harness as an agent session, and on
#      Linux and macOS that the launcher setup agent writes does the same.
#
# Setup, the try request and the agent checks together must take less than 90
# seconds; each command is stopped when that budget is spent.
#
# It writes the current user's keychain entry and, on Linux and Windows, uses a
# scratch HOME; run it on a throwaway account or runner.
set -euo pipefail

bin=${1:?usage: e2e.sh <bin-dir> <keychain|bitwarden>}
vault=${2:?usage: e2e.sh <bin-dir> <keychain|bitwarden>}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
limit=90
canary="canary-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
work=$(mktemp -d)
os=$(uname -s)

ext=""
case "$os" in MINGW* | MSYS* | CYGWIN*) ext=".exe" ;; esac
export KEYLATCH_BIN="$bin/keylatch$ext"
export PATH="$bin:$bin/harness:$PATH"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

[[ -x $KEYLATCH_BIN ]] || fail "$KEYLATCH_BIN is not an executable"
for tool in jq curl; do
  command -v "$tool" >/dev/null || fail "$tool is not installed"
done

daemon=""
cleanup() {
  [[ -z $daemon ]] || kill "$daemon" 2>/dev/null || true
  # Setup started a background gateway; stop it so a later run starts clean.
  "$KEYLATCH_BIN" gateway down >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# A scratch home keeps the run away from the account's own files, the shell
# profile setup may write to included. macOS keeps the real one: the Security
# framework finds the default keychain through it.
scratch="$work/home"
mkdir -p "$scratch"
if [[ $os != Darwin ]]; then
  export HOME="$scratch" XDG_CONFIG_HOME="$scratch/.config" XDG_DATA_HOME="$scratch/.local/share" XDG_STATE_HOME="$scratch/.local/state" XDG_CACHE_HOME="$scratch/.cache"
  mkdir -p "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_STATE_HOME" "$XDG_CACHE_HOME"
  if [[ -n $ext ]]; then USERPROFILE=$(cygpath -w "$scratch") && export USERPROFILE; fi
fi
cfg="$work/config"
# Git Bash on Windows cannot set a mode on a folder it makes (access there is
# controlled by ACLs), so the mode is asked for everywhere else only.
case "$os" in
  MINGW* | MSYS* | CYGWIN*) mkdir "$cfg" ;;
  *) mkdir -m 700 "$cfg" ;;
esac
if [[ -n $ext ]]; then cfg=$(cygpath -m "$cfg"); fi
export KEYLATCH_CONFIG_DIR="$cfg"

case "$vault" in
keychain)
  if [[ $os == Darwin ]]; then
    # The keychain vault keeps the secrets in the keychain. The identity that wraps keylatch's own files is
    # handed over in a file, as an operator does: in the keychain, macOS would ask for the keychain password
    # (the item setup writes) or ask whether keylatchd may use an item keylatch created, and nobody here
    # can answer either.
    head -c 32 /dev/urandom >"$work/age-identity"
    chmod 600 "$work/age-identity"
    export KEYLATCH_AGE_IDENTITY="$work/age-identity"
  fi
  ;;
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
  # With no OS keychain the keys that wrap keylatch's own files come from an
  # age identity, as in the container image.
  head -c 32 /dev/urandom >"$work/age-identity"
  chmod 600 "$work/age-identity"
  export KEYLATCH_AGE_IDENTITY="$work/age-identity"
  ;;
*) fail "unknown vault $vault" ;;
esac

start=$SECONDS
# within runs a command and stops it when the shared time budget is spent.
# Standard input passes through; a command started in the background would
# otherwise get none.
within() {
  local left=$((limit - (SECONDS - start)))
  ((left > 0)) || fail "the ${limit}s budget was spent before: $*"
  "$@" <&0 &
  local pid=$!
  # Detached from the output pipes, or a command substitution would wait for the sleep.
  (sleep "$left" && kill "$pid" 2>/dev/null) >/dev/null 2>&1 &
  local dog=$!
  local rc=0
  wait "$pid" || rc=$?
  kill "$dog" 2>/dev/null || true
  wait "$dog" 2>/dev/null || true
  return "$rc"
}
kl() { within "$KEYLATCH_BIN" "$@"; }

# dump_hung prints what a process that stopped answering, and its children, wait on, then stops them:
# the process state, on macOS whether a keychain dialog is up and the native stacks from sample (which
# reach into the Security framework), and last its output, with the Go stacks the runtime writes on
# SIGQUIT when GOTRACEBACK=all is set.
dump_hung() {
  local label="$1" pid="$2" out="$3" tree=("$2") child
  if command -v pgrep >/dev/null; then
    while read -r child; do tree+=("$child"); done < <(pgrep -P "$pid" || true)
  fi
  ps -o pid,ppid,stat,etime,command -p "$(IFS=,; echo "${tree[*]}")" >&2 || ps >&2 || true
  if [[ $os == Darwin ]]; then
    pgrep -lf SecurityAgent >&2 || echo "no SecurityAgent process (no keychain dialog is up)" >&2
    for p in "${tree[@]}"; do
      echo "-- native stacks of $p" >&2
      sample "$p" 1 -mayDie 2>&1 | sed -n '/^Call graph:/,/^Total number in stack/p' | head -n 150 >&2 || true
    done
  fi
  kill -QUIT "${tree[@]}" 2>/dev/null || true
  sleep 3
  kill -KILL "${tree[@]}" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  echo "-- output of $label, with its Go stacks (SIGQUIT)" >&2
  cat "$out" >&2
}

# watched runs keylatch like kl, with its standard error in $1. If it is still running
# after hang_after seconds, dump_hung prints what it waits on and stops it.
hang_after=60
watched() {
  local err="$1"
  shift
  GOTRACEBACK=all "$KEYLATCH_BIN" "$@" 2>"$err" &
  local pid=$! waited=0
  while kill -0 "$pid" 2>/dev/null && ((waited < hang_after)); do
    sleep 1
    waited=$((waited + 1))
  done
  if ! kill -0 "$pid" 2>/dev/null; then
    wait "$pid"
    return
  fi
  echo "== keylatch $1 is still running after ${hang_after}s; what it waits on" >&2
  dump_hung "keylatch $1" "$pid" "$err"
  return 124
}

# result prints the JSON object a run that never prompts leaves as the last line
# of stderr.
result() { tail -n 1 "$1"; }

if [[ $os == Darwin && $vault == keychain ]]; then
  # What the keychain calls below will see; a keychain that is locked, or not
  # the default, makes setup wait or fail.
  echo "== the keychain this run uses"
  security default-keychain -d user
  security list-keychains -d user
  security show-keychain-info "$(security default-keychain -d user | tr -d ' "')" 2>&1
fi

echo "== set the vault up [$((SECONDS - start))s]"
if [[ $os == Darwin ]]; then
  # A keychain call that waits on a dialog hangs without a word; this setup prints why.
  watched "$work/first.err" setup --vault "$vault" --broker=no --yes >"$work/first.out" </dev/null ||
    { tail -n 20 "$work/first.err" >&2; fail "setup --vault $vault failed"; }
else
  kl setup --vault "$vault" --broker=no --yes >"$work/first.out" 2>"$work/first.err" </dev/null || { tail -n 20 "$work/first.err" >&2; fail "setup --vault $vault failed"; }
fi
result "$work/first.err" | jq -e --arg v "$vault" '.ok == true and .vault == $v and .steps[0].status == "done"' >/dev/null ||
  { tail -n 5 "$work/first.err" >&2; fail "the first setup did not report the vault as done"; }
[[ ! -s $work/first.out ]] || fail "an unattended setup wrote to stdout"

echo "== store a throwaway key for the stub provider [$((SECONDS - start))s]"
printf '%s' "$canary" | kl connection add openai --non-interactive --no-test -f api_key=@- >/dev/null || fail "connection add failed"

echo "== keylatch setup --vault $vault --connect openai --agents claude-code --broker=no --yes [$((SECONDS - start))s]"
kl setup --vault "$vault" --connect openai --agents claude-code --broker=no --yes >"$work/setup.out" 2>"$work/setup.err" </dev/null || { tail -n 30 "$work/setup.err" >&2; fail "setup failed"; }
cat "$work/setup.err"
result "$work/setup.err" >"$work/setup.json"
jq -e '.ok == true and ([.steps[] | select(.id == "vault" or .id == "connect" or .id == "agents" or .id == "check") | .status] | all(. == "done"))' "$work/setup.json" >/dev/null ||
  fail "setup did not finish the vault, connect, agents and check steps"
jq -e '.doctor != null and .doctor.fail == 0' "$work/setup.json" >/dev/null || fail "the result has no doctor summary, or the check failed"
[[ ! -s $work/setup.out ]] || fail "an unattended setup wrote to stdout"
try=$(jq -r '.try // empty' "$work/setup.json")
allow=$(jq -r '.allow // empty' "$work/setup.json")
[[ $try == "keylatch run openai -- "* ]] || fail "setup did not print the try command: $try"
[[ $allow == "keylatch policy allow openai --as "?*" --runtime "* ]] || fail "setup did not name the command that allows the request: $allow"
# An unattended setup never grants access and never sends the request: it skips
# the step and names the command that allows it, for the kind of caller this
# machine's commands run as (a host in a plain shell, a service on a runner).
jq -e '.steps[] | select(.id == "try") | .status == "skipped"' "$work/setup.json" >/dev/null || fail "the try step was not skipped"
read -ra aw <<<"$allow"
kind=${aw[5]}
mode=${aw[7]}
grep -rqF "$canary" "$work/first.err" "$work/setup.err" "$work/setup.out" && fail "setup printed the key"

echo "== let commands you run yourself use the connection [$((SECONDS - start))s]"
if [[ $os == Linux ]]; then
  # The presence check wants a person at a terminal, so run the printed command
  # on a pseudo-terminal and type the answer.
  read -ra words <<<"$allow"
  words[0]=$KEYLATCH_BIN
  within python3 "$here/pty_answer.py" '(?i)yes=yes' -- "${words[@]}" >"$work/allow.out" || { cat "$work/allow.out" >&2; fail "policy allow did not complete"; }
else
  # No terminal to drive here: write the document that command writes.
  mkdir -p "$cfg/policy.d"
  printf '{"schema_version": 2, "connection": "openai", "default": "deny", "callers": {"%s": {"allow": true}}}\n' "$kind" >"$cfg/policy.d/openai.json"
  chmod 700 "$cfg/policy.d" && chmod 600 "$cfg/policy.d/openai.json"
fi
kl policy check openai --as "$kind" --runtime "$mode" >/dev/null || fail "the policy still refuses $kind callers"

# keylatch starts its background daemon through the terminal user interface,
# which needs a terminal. A script starts keylatchd itself, as a service would.
# The CLI looks for it on this port only.
echo "== start keylatchd [$((SECONDS - start))s]"
if curl -sf http://127.0.0.1:7890/health >/dev/null; then fail "something already answers on 127.0.0.1:7890, where keylatchd must listen"; fi
GOTRACEBACK=all "$bin/keylatchd$ext" >"$work/keylatchd.log" 2>&1 &
daemon=$!
for _ in $(seq 1 50); do
  curl -sf http://127.0.0.1:7890/health >/dev/null && break
  kill -0 "$daemon" 2>/dev/null || break
  sleep 0.2
done
if ! curl -sf http://127.0.0.1:7890/health >/dev/null; then
  if kill -0 "$daemon" 2>/dev/null; then
    echo "== keylatchd is running but does not answer after 10s; what it waits on" >&2
    dump_hung keylatchd "$daemon" "$work/keylatchd.log"
  else
    rc=0
    wait "$daemon" || rc=$?
    echo "== keylatchd exited with status $rc; its output:" >&2
    cat "$work/keylatchd.log" >&2
  fi
  daemon=""
  fail "keylatchd did not answer on 127.0.0.1:7890"
fi

echo "== try request [$((SECONDS - start))s]"
# The command setup printed, up to the provider's own command: the one part
# that would leave the machine is replaced by the fake harness.
read -ra tw <<<"$try"
dash=0
for i in "${!tw[@]}"; do
  [[ ${tw[$i]} == "--" ]] && { dash=$i; break; }
done
((dash > 0)) || fail "the try command has no --: $try"
seen=$(kl "${tw[@]:1:dash-1}" --allow claude -- claude env OPENAI_API_KEY) || fail "the try request failed"
[[ -n $seen ]] || fail "the command saw no key at all, so it could not have made the request"
[[ $seen != *"$canary"* ]] || fail "the command saw the real key"

# agent_session says whether keylatch classifies the process that asks as an
# agent session, and which harness it names.
is_agent() {
  jq -e '.agent_session.detected == true and .agent_session.harness == "claude-code"' <<<"$1" >/dev/null
}

echo "== harness session [$((SECONDS - start))s]"
session=$(CLAUDECODE=1 CLAUDE_CODE_ENTRYPOINT=cli claude agent)
is_agent "$session" || { echo "$session" >&2; fail "a process with the harness's environment was not classified as an agent"; }
# The stand-in is named like the harness, so it counts as one by ancestry; a
# plain process is keylatch asked straight from this script.
plain=$(env -u CLAUDECODE -u CLAUDE_CODE_ENTRYPOINT "$KEYLATCH_BIN" doctor --json || true)
! is_agent "$plain" || { jq -c .agent_session <<<"$plain" >&2; fail "a plain process was classified as an agent"; }

# An unattended setup writes no launcher, so write it the way a person would:
# setup agent, on a terminal, answering the offer for a wrapper on PATH. Windows
# has no pseudo-terminal to give it.
if [[ -z $ext ]]; then
  echo "== launcher and wrapped harness"
  within python3 "$here/pty_answer.py" '(?i)Make this change=y' 'Add \[a\]lias=w' -- "$KEYLATCH_BIN" setup agent claude-code >"$work/agent.out" || { cat "$work/agent.out" >&2; fail "setup agent did not complete"; }
  [[ -f $HOME/.local/bin/claude ]] || { cat "$work/agent.out" >&2; fail "setup agent wrote no wrapper"; }
  wrapped=$(PATH="$HOME/.local/bin:$PATH" within python3 -c 'import pty, sys; sys.exit(pty.spawn(["claude", "agent"]) >> 8)' | tr -d '\r')
  is_agent "$wrapped" || { echo "$wrapped" >&2; fail "the wrapped harness was not classified as an agent"; }
fi

elapsed=$((SECONDS - start))
echo "setup, try request and agent checks took ${elapsed}s (limit ${limit}s)"
((elapsed <= limit)) || fail "took ${elapsed}s, over the ${limit}s limit"
echo "PASS"
