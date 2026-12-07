#!/usr/bin/env bash
# Fails when tracked files carry a retired runtime-mode name or the name of a
# command that no longer exists. The product has
# five runtime modes (gateway, placeholder, adapter, minted, contained); the
# older names must not come back in code, docs, templates or tests. A command
# name is matched only as `keylatch <old name>`, so a word that is also a name
# today (a "status" page, the keylatch_status MCP tool) is not a hit.
#
#   check-retired-names.sh              scan every tracked file
#   check-retired-names.sh --self-test  check the rules against a temp repo
#
# Exceptions live in scripts/ci/retired-names-allow.txt, one per line:
#   path # reason
#   path::line-pattern # reason
# The second form excuses only the lines of that file that match the extended
# regex. A reason is mandatory, and adding an entry needs review. CHANGELOG.md
# is exempt: it records history.
set -euo pipefail

ALLOW_REL="scripts/ci/retired-names-allow.txt"
SELF_REL="scripts/ci/check-retired-names.sh"

# The removed top-level commands and their removed subcommands, as the
# alternatives that may follow the binary name.
CMDS='agent (install|setup|snippet|uninstall)|scaffold|export|init|ci|install-guard|bootstrap|launch|call|connect|connections|list|status|describe|test|validate|disconnect|rollback|secret (add|list|show|rm|approve|reject)|search|set|local-only|backup|restore|backend (list|login|upgrade-trust|vault|init)|bw-init|op-init|keychain-init|keychain-clear|keychain-list|keychain-repair-acl|bw|bw-list|op|op-list|migrate|keyring|keys|crypto|drill|sync|key (sign|verify|encrypt|decrypt|jwt-sign|allow|revoke|list|agent)|mint|catalog|registry (list|describe|validate|scaffold|reload)|check-expiry|completion|actors|service (enroll|list|revoke|render-unit-lines)|machine (issue|list|revoke)|allow|grant|approve|deny|explain|proxy (up|down|status|ca|token)|env|paths|runtime doctor|modes|security|help-topic|recipes|scope|scan|verify|version|versions|destroy-version|experimental|get|token broker|doctor --repair|audit (since|head|prune)|broker (install|enroll-presence|export-to-user|rotate-keys|revoke|dry-run)|gateway (init|install|systemd|config|token renew)|policy (init|import|export|remove)|config list'

# What may stand before the binary name: a boundary, or an escaped newline, tab
# or carriage return inside a string literal ("\nkeylatch status").
BEFORE='(^|[^-A-Za-z0-9_/.]|\\[nrt])'

# A shell variable that holds the binary: $bin, "$KEYLATCH_BIN", ${KL}, "$kl".
BINVAR='\$\{?[A-Za-z_]*([Bb][Ii][Nn]|[Kk][Ee][Yy][Ll][Aa][Tt][Cc][Hh]|KL|kl)[A-Za-z_]*\}?"?'

TEXT_GLOBS='*.go *.md *.yaml *.yml *.json *.ts *.tsx *.rs *.sh *.toml *.1 *.txt'

# Go and Rust tests (tests/, internal/**/_test.go, cmd/) pass the command as an
# argument list: run(t, keylatchBin, "policy", "init"). The removed two-word
# commands as consecutive string arguments:
ARGV2='"(agent", *"(install|setup|snippet|uninstall)|secret", *"(add|list|show|rm|approve|reject)|backend", *"(list|login|upgrade-trust|vault|init)|key", *"(sign|verify|encrypt|decrypt|jwt-sign|agent)|registry", *"(list|describe|validate|scaffold|reload)|service", *"(enroll|revoke|render-unit-lines)|machine", *"(issue|revoke)|proxy", *"(up|down|ca|token)|runtime", *"doctor|audit", *"(since|head|prune)|broker", *"(install|enroll-presence|export-to-user|rotate-keys|revoke|dry-run)|gateway", *"(init|install|systemd|config)|policy", *"(init|import|export|remove)|config", *"list)"'
# The removed one-word commands as the first argument after a value that names
# the binary (keylatchBin, installedKeylatch(), kl, bin, exe, self):
ARGV1_BIN='([Kk]eylatch[A-Za-z]*(\(\))?|\b(kl|bin|exe|self|binPath|klBin))'
ARGV1_CMDS='scaffold|export|init|ci|install-guard|bootstrap|launch|call|connect|connections|list|status|describe|test|validate|disconnect|rollback|search|set|local-only|backup|restore|bw-init|op-init|keychain-init|keychain-clear|keychain-list|keychain-repair-acl|bw|bw-list|op|op-list|migrate|keyring|keys|crypto|drill|sync|mint|catalog|check-expiry|completion|actors|allow|grant|approve|deny|explain|env|paths|modes|security|help-topic|recipes|scope|scan|verify|version|versions|destroy-version|experimental|get'

# name|extended regex|path globs (empty: every tracked file)
RULES=(
  'retired mode name|gateway_typed|gateway_sdk|gateway_proxy|github_app_proxy|direct_classic|presence_for_D6|typed_action|gateway_session|'
  'retired --tier flag|--tier\b|'
  "retired run flag|--approval-jwt\\b|${TEXT_GLOBS}"
  'retired tier id|\bD[1-6]\b|*.go *.md *.yaml *.yml *.json *.ts *.tsx *.rs *.sh *.toml'
  "retired command name|${BEFORE}keylatch (${CMDS})\\b|${TEXT_GLOBS}"
  "retired command name (binary in a shell variable)|${BINVAR} (${CMDS})\\b|*.go *.md *.yaml *.yml *.sh *.txt"
  "retired command name (binary behind a shell function)|${BEFORE}(kl|[a-z_]+_keylatch|keylatch_[a-z_]+) (${CMDS})\\b|*.yaml *.yml *.sh"
  "retired command as an argument list|${ARGV2}|*.go *.rs"
  "retired command as the first argument|${ARGV1_BIN}, *\"(${ARGV1_CMDS})\"|*.go *.rs"
  "retired setup flag|${BEFORE}keylatch setup( [^|&;]*)? --(headless|backend)\\b|${TEXT_GLOBS}"
  "retired setup flag as an argument list|\"setup\", *(\"[^\"]*\", *)*\"--(headless|backend)|*.go *.rs"
  "retired top-level command with a flag|${BEFORE}keylatch ((proxy|registry|agent) +-|audit +(-n\\b|--(since|until|head|prune|limit|last|follow|tail|format|output|older-than|keep|days)\\b))|${TEXT_GLOBS}"
)

die() { echo "check-retired-names: $*" >&2; exit 2; }

load_allow() {
  ALLOW_PATHS=()
  ALLOW_PATTERNS=()
  local file="$1" line reason entry n=0
  [[ -f "$file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    [[ -z "${line//[[:space:]]/}" || "$line" == \#* ]] && continue
    [[ "$line" == *" # "* ]] || die "$file:$n: entry needs a ' # reason'"
    reason="${line#* # }"
    [[ -n "${reason//[[:space:]]/}" ]] || die "$file:$n: empty reason"
    entry="${line%% # *}"
    if [[ "$entry" == *::* ]]; then
      ALLOW_PATHS+=("${entry%%::*}")
      ALLOW_PATTERNS+=("${entry#*::}")
    else
      ALLOW_PATHS+=("$entry")
      ALLOW_PATTERNS+=("")
    fi
  done <"$file"
}

# allowed PATH CONTENT: true when an entry names the path and either has no
# line pattern or its pattern matches the content of the hit.
allowed() {
  local path="$1" content="$2" i
  for i in "${!ALLOW_PATHS[@]}"; do
    [[ "${ALLOW_PATHS[$i]}" == "$path" ]] || continue
    [[ -z "${ALLOW_PATTERNS[$i]}" ]] && return 0
    printf '%s\n' "$content" | grep -qE -e "${ALLOW_PATTERNS[$i]}" && return 0
  done
  return 1
}

scan_all() {
  local root rule name re globs hit path rest status=0 spec
  root="$(git rev-parse --show-toplevel)"
  cd "$root"
  load_allow "$root/$ALLOW_REL"
  for rule in "${RULES[@]}"; do
    # The regex may itself contain '|', so split from both ends.
    name="${rule%%|*}"
    rule="${rule#*|}"
    globs="${rule##*|}"
    re="${rule%|*}"
    spec=(. ":(exclude)$ALLOW_REL" ":(exclude)$SELF_REL" ":(exclude)CHANGELOG.md")
    if [[ -n "$globs" ]]; then
      read -ra spec <<<"$globs"
      spec+=(":(exclude)$ALLOW_REL" ":(exclude)$SELF_REL" ":(exclude)CHANGELOG.md")
    fi
    while IFS= read -r hit; do
      [[ -n "$hit" ]] || continue
      path="${hit%%:*}"
      rest="${hit#*:}"
      allowed "$path" "${rest#*:}" && continue
      echo "$hit  [$name]"
      status=1
    done < <(git grep -nIE -e "$re" -- "${spec[@]}" || true)
  done
  if [[ $status -ne 0 ]]; then
    echo "check-retired-names: retired runtime-mode names found" >&2
  else
    echo "check-retired-names: clean"
  fi
  return $status
}

self_test() {
  local script failed=0
  script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  git init -q "$tmp"

  gate() { ( cd "$tmp" && bash "$script" >/dev/null 2>&1 ) && echo pass || echo fail; }
  check() { # check pass|fail <description>
    local got
    got="$(gate)"
    if [[ "$got" != "$1" ]]; then
      echo "self-test FAIL: $2 (wanted $1, got $got)" >&2
      failed=1
    fi
  }
  seed() { mkdir -p "$(dirname "$tmp/$1")"; printf '%s\n' "$2" >"$tmp/$1"; git -C "$tmp" add "$1"; }
  unseed() { git -C "$tmp" rm -qf --cached "$1"; rm -f "$tmp/$1"; }
  case_run() { # case_run pass|fail <file> <content> <description>
    seed "$2" "$3"
    check "$1" "$4"
    unseed "$2"
  }

  seed clean.go '// runs with the gateway runtime'
  check pass "clean tree"
  unseed clean.go
  case_run fail sample.go '// uses gateway_sdk' "gateway_sdk"
  case_run fail sample.go 'const m = "gateway_typed"' "gateway_typed"
  case_run fail sample.go '// uses D5' "D5"
  case_run fail sample.md 'tier D3 is placeholder' "D3 in markdown"
  case_run fail sample.go '// presence_for_D6' "presence_for_D6"
  case_run fail sample.md 'run --tier agent' "--tier flag"
  case_run fail sample.sh 'echo D4' "D4 in a shell script"
  case_run fail sample.yml 'run: echo D2' "D2 in a workflow file"
  case_run fail sample.toml 'tier = "D3"' "D3 in a toml file"
  case_run fail sample.go '// the gateway_session helper' "gateway_session"
  case_run fail sample.md 'keylatch run openai --approval-jwt x -- env' "run --approval-jwt"
  case_run pass sample.md 'use --tiers' "--tiers is a different word"
  case_run pass sample.txt 'D5' "D5 outside the scanned extensions"
  case_run pass sample.go 'var hexD5x = 1' "D5 inside a longer word"
  case_run fail sample.md 'run `keylatch connect openai`' "keylatch connect"
  case_run fail sample.md 'keylatch launch -- claude' "keylatch launch"
  case_run fail sample.sh 'keylatch broker install' "keylatch broker install"
  case_run fail sample.md 'keylatch gateway token renew --file f' "keylatch gateway token renew"
  case_run fail sample.go 'hint := "run keylatch doctor --repair"' "keylatch doctor --repair"
  case_run fail sample.yml 'run: keylatch ci exchange --provider github-actions' "keylatch ci exchange"
  case_run fail sample.go 'out := "ok\nkeylatch status\n"' "an escaped newline before a retired command"
  case_run fail sample.go 'out := "ok\tkeylatch list"' "an escaped tab before a retired command"
  case_run pass sample.go 'out := "ok\nkeylatch connection list\n"' "an escaped newline before a current command"
  case_run pass sample.go 'out := "ok\nnokeylatch status"' "a letter before the binary name"
  case_run fail sample.sh '"$bin" status' "a quoted binary variable"
  case_run fail sample.sh '$bin get openai' "an unquoted binary variable"
  case_run fail sample.sh '"$KEYLATCH_BIN" list' "KEYLATCH_BIN"
  case_run fail sample.sh '"${KEYLATCH_BIN}" mint --ttl 1h' "braced KEYLATCH_BIN"
  case_run fail sample.sh 'out=$("$kl" export)' "a kl variable"
  case_run pass sample.sh '"$bin" connection list' "a binary variable with a current command"
  case_run pass sample.sh '"$KEYLATCH_BIN" run openai -- env' "KEYLATCH_BIN with run"
  case_run pass sample.sh 'git status' "git status"
  case_run pass sample.sh 'docker "$image" list' "a variable that is not the binary"
  case_run fail ci.yml '          kl bootstrap --backend file' "a kl shell function in a workflow"
  case_run fail sample.sh 'run_keylatch status' "a run_keylatch shell function"
  case_run pass ci.yml '          kl setup vault file' "a kl shell function with a current command"
  case_run pass sample.sh 'ekl status' "a longer word ending in kl"
  case_run fail sample.md 'keylatch proxy --port 8080' "bare proxy with a flag"
  case_run fail sample.md 'keylatch registry --json' "bare registry with a flag"
  case_run fail sample.md 'keylatch agent --mode run' "bare agent with a flag"
  case_run fail sample.md 'keylatch audit --since 1h' "audit with a removed flag"
  case_run pass sample.md 'keylatch audit --json' "audit with a global flag"
  case_run pass sample.md 'keylatch audit verify' "audit with a subcommand"
  case_run pass sample.md 'keylatch connection add openai' "the new connection command"
  case_run pass sample.md 'keylatch broker status' "a broker command that stayed"
  case_run pass sample.md 'keylatch audit verify' "an audit command that stayed"
  case_run fail sample.md 'keylatch setup --headless --backend op' "setup --headless"
  case_run fail sample.sh 'keylatch setup --backend=bw' "setup --backend"
  case_run fail sample.yml 'run: keylatch setup --non-interactive --headless' "setup with --headless after another flag"
  case_run fail tests/x_test.go 'run(t, bin, "setup", "--headless", "--backend", "file")' "setup --headless as an argument list"
  case_run pass sample.md 'keylatch setup --vault bitwarden --yes' "setup with the new flags"
  case_run pass sample.md 'keylatch gateway up --backend x' "another command may keep a flag of that name"
  case_run pass sample.go 'name: "keylatch_status"' "an MCP tool name is not a command"
  case_run pass sample.md 'the Keylatch status page' "prose with a capital letter"
  case_run fail tests/broker/seed_test.go 'res := b.AsUser(t, installedKeylatch(), "policy", "init")' "policy init as an argument list in tests/"
  case_run fail tests/broker/seed_test.go 'args := []string{"secret", "add", name, "--value-stdin"}' "secret add as an argument list in tests/"
  case_run fail tests/broker/seed_test.go '{"policy", "init"},' "a table row of a removed command"
  case_run fail internal/cli/x_test.go 'run(t, keylatchBin, "launch", "--", "claude")' "launch after the binary in a Go test"
  case_run fail tests/containment/x_test.go 'exec.Command(kl, "status")' "status after a kl binary value"
  case_run pass tests/broker/seed_test.go 'res := b.AsUser(t, installedKeylatch(), "policy", "allow", "openai")' "a current two-word command as an argument list"
  case_run pass tests/broker/seed_test.go 'exec.Command(kl, "connection", "list")' "a current command after the binary"
  case_run pass internal/x/x_test.go 'exec.Command("git", "status")' "git status as an argument list"

  seed CHANGELOG.md 'Removed gateway_sdk and D5'
  check pass "CHANGELOG is exempt"
  unseed CHANGELOG.md

  seed a.go '// gateway_sdk kept'
  seed "$ALLOW_REL" 'a.go # third-party test vector keeps the name'
  check pass "allowlist entry is honoured"
  seed "$ALLOW_REL" 'a.go'
  check fail "allowlist entry without a reason is rejected"
  seed "$ALLOW_REL" 'b.go # other file'
  check fail "allowlist entry is scoped to its path"
  seed "$ALLOW_REL" 'a.go::gateway_sdk kept # line pattern matches'
  check pass "line pattern excuses a matching line"
  seed "$ALLOW_REL" 'a.go::something else # line pattern does not match'
  check fail "line pattern does not excuse other lines"

  [[ $failed -eq 0 ]] || return 1
  echo "check-retired-names: self-test passed"
}

case "${1:-}" in
  "") scan_all ;;
  --self-test) self_test ;;
  *) echo "usage: $0 [--self-test]" >&2; exit 2 ;;
esac
