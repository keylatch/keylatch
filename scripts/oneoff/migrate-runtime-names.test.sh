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

# Archive mode: a config backup holding an old-name policy document comes out as
# a new archive with migrated content and a manifest that matches it.
sha() { sha256sum "$1" | cut -d' ' -f1; }
a="$tmp/arc"; mkdir -p "$a/policy.d"
printf '{"schema_version":2,"connection":"x","default":"deny","callers":{"agent":{"allow":true,"tiers":["%s"]}}}' "$t" >"$a/policy.d/x.json"
printf '{"gateway":{"mode":"%s"}}' "gateway_""typed" >"$a/config.json"
jq -n --arg h1 "$(sha "$a/config.json")" --arg s1 "$(wc -c <"$a/config.json" | tr -d ' ')" \
      --arg h2 "$(sha "$a/policy.d/x.json")" --arg s2 "$(wc -c <"$a/policy.d/x.json" | tr -d ' ')" \
  '{format:"keylatch-config-backup",format_version:1,keylatch_version:"test",created_at:"2026-01-01T00:00:00Z",
    files:[{name:"config.json",size:($s1|tonumber),sha256:$h1},{name:"policy.d/x.json",size:($s2|tonumber),sha256:$h2}]}' >"$a/manifest.json"
tar -cf "$tmp/old.tar" -C "$a" manifest.json config.json policy.d/x.json
"$here/migrate-runtime-names.sh" --archive "$tmp/old.tar" --out "$tmp/new.tar" >/dev/null 2>&1
check "archive written" "test -f $tmp/new.tar"
check "manifest first" "[[ \$(tar -tf $tmp/new.tar | head -1) == manifest.json ]]"
mkdir "$tmp/n"; tar -xf "$tmp/new.tar" -C "$tmp/n"
check "archive policy migrated" "jq -e '.callers.agent.runtimes == [\"placeholder\",\"minted\"]' $tmp/n/policy.d/x.json >/dev/null"
check "archive config migrated" "jq -e '.gateway.mode == \"gateway\"' $tmp/n/config.json >/dev/null"
check "manifest matches files" "jq -r '.files[] | [.name,.size,.sha256] | @tsv' $tmp/n/manifest.json | while IFS=\$'\\t' read -r n s h; do [[ \$(wc -c <$tmp/n/\$n | tr -d ' ') == \$s && \$(sha $tmp/n/\$n) == \$h ]] || exit 1; done"
check "old archive untouched" "tar -xOf $tmp/old.tar policy.d/x.json | grep -q tiers"
check "existing output refused" "! $here/migrate-runtime-names.sh --archive $tmp/old.tar --out $tmp/new.tar >/dev/null 2>&1"

[[ $fail -eq 0 ]] && echo "migrate-runtime-names: ok"
exit $fail
