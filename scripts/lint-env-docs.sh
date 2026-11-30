#!/usr/bin/env bash
# lint-env-docs.sh
#
# Asserts that every KEYLATCH_* env var read in the production Go source has an
# entry in docs/cli/environment.md.
#
# Exit codes:
#   0  — all documented
#   1  — one or more undocumented KEYLATCH_* env vars found
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_DOC="${REPO_ROOT}/docs/cli/environment.md"
FAIL=0

if [[ ! -f "$ENV_DOC" ]]; then
  echo "FAIL: $ENV_DOC does not exist"
  exit 1
fi

# Extract all KEYLATCH_* names from production Go source.
# Only grep actual env-var reads (os.Getenv / env() / lookup() calls).
# Excludes _test.go files by filtering on file name before grepping.
TMP_VARS="$(mktemp)"
trap 'rm -f "$TMP_VARS"' EXIT

# scan prints the lines of non-test .go files that match the pattern. A file
# set with no match is not an error (grep exits 1 for that); a read error is.
scan() {
  grep -rhE --include='*.go' --exclude='*_test.go' "$1" "${REPO_ROOT}/internal" "${REPO_ROOT}/cmd" || [[ $? -eq 1 ]]
}

scan '(os\.Getenv|os\.LookupEnv)\("KEYLATCH_[A-Z_]+"' \
| { grep -oE 'KEYLATCH_[A-Z_]+' || true; } \
| sort -u > "$TMP_VARS"

# Also capture env() / lookup() call patterns used in the paths package.
scan 'env\("KEYLATCH_[A-Z_]+"\)|lookup\("KEYLATCH_[A-Z_]+"\)' \
| { grep -oE 'KEYLATCH_[A-Z_]+' || true; } \
| sort -u >> "$TMP_VARS"

sort -u "$TMP_VARS" -o "$TMP_VARS"

COUNT=$(wc -l < "$TMP_VARS" | tr -d ' ')
echo "Checking ${COUNT} KEYLATCH_* vars against $ENV_DOC..."

while IFS= read -r var; do
  [[ -z "$var" ]] && continue
  if ! grep -qF "$var" "$ENV_DOC"; then
    echo "FAIL  Undocumented: $var"
    FAIL=1
  fi
done < "$TMP_VARS"

if [[ $FAIL -eq 0 ]]; then
  echo "PASS  All KEYLATCH_* env vars are documented in docs/cli/environment.md"
  exit 0
else
  echo ""
  echo "FAIL  Add missing variables to docs/cli/environment.md"
  exit 1
fi
