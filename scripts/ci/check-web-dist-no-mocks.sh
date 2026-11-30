#!/usr/bin/env bash
# check-web-dist-no-mocks.sh — fail when the production web bundle contains demo data.
# The mock data in web/src/lib/mockData.ts must be reachable only behind
# import.meta.env.DEV, so a production build has to drop it.
# Usage: scripts/ci/check-web-dist-no-mocks.sh [dist-dir]   (default: web/dist;
# CI also runs it on internal/ui/web/dist, the copy the server embeds)
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
dist="${1:-$root/web/dist}"

# Strings that exist only in web/src/lib/mockData.ts. The sentinel is the primary marker.
markers=(
  'keylatch-dev-mock'
  'appr_demo_01'
  '0.9.0-demo'
  'demo-request-hash'
  'conn-anthropic-01'
  'keychain://stripe/billing'
)

if [[ ! -d "$dist" ]]; then
  echo "check-web-dist-no-mocks: $dist not found; build the web UI first" >&2
  exit 2
fi
if [[ ! -f "$dist/index.html" ]]; then
  echo "check-web-dist-no-mocks: $dist/index.html is missing; this is not a built web UI" >&2
  exit 2
fi

status=0
for m in "${markers[@]}"; do
  if grep -rlF -- "$m" "$dist" >/dev/null 2>&1; then
    echo "check-web-dist-no-mocks: mock marker '$m' found in:" >&2
    grep -rlF -- "$m" "$dist" >&2
    status=1
  fi
done

if [[ $status -eq 0 ]]; then
  echo "check-web-dist-no-mocks: OK, no mock markers in $dist"
fi
exit "$status"
