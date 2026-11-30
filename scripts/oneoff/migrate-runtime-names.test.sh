#!/usr/bin/env bash
# Checks migrate-runtime-names.sh on small samples: rules are rewritten only at
# the document root, a nested object with the same keys is left alone, YAML
# stays YAML, and each rule that loses gateway or becomes minted-only warns.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
t="D""3"
fail=0
check() { if ! eval "$2"; then echo "FAIL: $1" >&2; fail=1; fi; }

printf '{"connection":"x","extra":{"callers":{"agent":{"allow":true,"tiers":["%s"]}}},"callers":{"agent":{"allow":true,"tiers":["%s"]},"host":{"allow":true,"tiers":[]}}}' "$t" "$t" >"$tmp/p.json"
printf 'connection: x\nextra:\n  callers:\n    agent:\n      tiers: [%s]\ncallers:\n  agent:\n    allow: true\n    tiers: [%s]\n' "$t" "$t" >"$tmp/p.yaml"

"$here/migrate-runtime-names.sh" "$tmp/p.json" "$tmp/p.yaml" >/dev/null 2>"$tmp/warn"

check "root rule rewritten" "jq -e '.callers.agent.runtimes == [\"placeholder\",\"minted\"] and (.callers.agent | has(\"tiers\") | not)' $tmp/p.json >/dev/null"
check "nested rule left alone" "jq -e '.extra.callers.agent.tiers == [\"$t\"]' $tmp/p.json >/dev/null"
check "yaml stays yaml" "! head -c1 $tmp/p.yaml | grep -q '{' && grep -q '^callers:' $tmp/p.yaml"
check "yaml nested rule left alone" "yq -e '.extra.callers.agent.tiers[0] == \"$t\"' $tmp/p.yaml >/dev/null"
check "gateway warning" "grep -q 'p.json: callers.agent: no longer allows' $tmp/warn"
check "empty list warning" "grep -q 'p.json: callers.host: an empty tiers list' $tmp/warn"
check "no warning for the nested rule" "! grep -q 'extra' $tmp/warn"

[[ $fail -eq 0 ]] && echo "migrate-runtime-names: ok"
exit $fail
