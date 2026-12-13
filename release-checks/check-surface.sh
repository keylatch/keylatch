#!/usr/bin/env bash
# Fails when the release surface lists something no test proves, or when the
# release build exposes or documents something it should not.
#
# usage: check-surface.sh [--root DIR] [--surface FILE]
#
# release-checks/surface.json is generated from the command tree, the support
# manifest, the web routes and the installer list by
#   KEYLATCH_UPDATE_SURFACE=1 go test ./internal/cli -run TestReleaseSurface
# and each entry names the test that proves it. This script fails on:
#   - a visible command, a flag, a Supported manifest row, a web page or an
#     installer with no proving test, or a proof that points at a missing file;
#   - a hidden command that is not one of the allowed plumbing commands;
#   - a document that mentions something removed from the release.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
surface=""
while (($#)); do
  case "$1" in
    --root) root="${2:?--root needs a value}"; shift 2 ;;
    --surface) surface="${2:?--surface needs a value}"; shift 2 ;;
    *) echo "usage: check-surface.sh [--root DIR] [--surface FILE]" >&2; exit 2 ;;
  esac
done
surface="${surface:-$root/release-checks/surface.json}"
[[ -f "$surface" ]] || { echo "error: $surface does not exist; run KEYLATCH_UPDATE_SURFACE=1 go test ./internal/cli -run TestReleaseSurface" >&2; exit 1; }

# Hidden commands the release build may carry: helpers other programs call.
ALLOWED_HIDDEN=("keylatch git-credential" "keylatch docker-credential" "keylatch health" "keylatch guard" "keylatch mcp" "keylatch sbx-credential")

# Removed items a document must not mention (ERE). A line that says the item is
# not in this release, or is experimental, is a statement about the removal.
REMOVED_PATTERNS=(
  '\b(gcp-sm|gcpsm|azure-kv|azurekv|doppler|infisical|op-connect|opconnect|bws)\b'
  'KEYLATCH_RECEIPTS_PATH'
  'services/(telemetry|receipt-share)'
  'apv_root_hmac|approval_root_req'
)
# Documents that name a removed item for another reason: the list of what only
# an experimental build contains, and the vendor CLIs the agent guard blocks.
REMOVED_ALLOWED_FILES=("docs/experimental.md" "docs/harnesses/claude-code.md")

command -v jq >/dev/null || { echo "error: jq is required" >&2; exit 2; }
if ! jq -e '
  (.commands | type == "array" and length > 0) and
  (.manifest | type == "array" and length > 0) and
  (.pages | type == "array" and length > 0) and
  (.installers | type == "array" and length > 0) and
  all(.commands[]; has("path") and has("hidden") and has("test") and (.flags | type == "array")) and
  all(.manifest[]; has("id") and has("status") and has("test")) and
  all(.pages[]; has("route") and has("test")) and
  all(.installers[]; has("name") and has("test"))' "$surface" >/dev/null 2>&1; then
  echo "FAIL  $surface is not a release surface: expected non-empty commands, manifest, pages and installers" >&2
  exit 1
fi

fail=0
report() {
  echo "FAIL  $*"
  fail=1
}

# Entries with no proving test.
problems=$(jq -r '
  (.commands[] | select(.hidden | not) | select(.test == "") | "visible command has no proving test: \(.path)"),
  (.commands[] | select(.hidden | not) | .path as $p | .flags[] | select(.test == "") | "flag has no proving test: \($p) \(.name)"),
  (.manifest[] | select(.status == "supported") | select(.test == "") | "supported manifest row has no proving test: \(.id)"),
  (.pages[] | select(.test == "") | "web page has no proving test: \(.route)"),
  (.installers[] | select(.test == "") | "installer has no proving test: \(.name)")' "$surface")
while IFS= read -r line; do [[ -z "$line" ]] || report "$line"; done <<<"$problems"

# Proofs that point at nothing.
proofs=$(jq -r '[.commands[].test, (.commands[].flags[].test), .manifest[].test, .pages[].test, .installers[].test] | map(select(. != "")) | unique[]' "$surface")
while IFS= read -r proof; do
  [[ -n "$proof" ]] || continue
  file="${proof%%:*}"
  if [[ "$proof" == *:* ]]; then
    [[ -d "$root/$file" ]] || report "proof names a missing directory: $proof"
  else
    [[ -f "$root/$file" ]] || report "proof names a missing file: $proof"
  fi
done <<<"$proofs"

# Hidden commands.
hidden=$(jq -r '.commands[] | select(.hidden) | .path' "$surface")
while IFS= read -r path; do
  allowed=0
  for ok in "${ALLOWED_HIDDEN[@]}"; do
    [[ "$path" == "$ok" ]] && allowed=1
  done
  [[ -z "$path" ]] || ((allowed)) || report "hidden command in the release build: $path"
done <<<"$hidden"

# Documents.
combined=$(IFS='|'; echo "${REMOVED_PATTERNS[*]}")
scan_roots=()
for f in README.md SECURITY.md docs; do
  [[ -e "$root/$f" ]] && scan_roots+=("$root/$f")
done
if ((${#scan_roots[@]})); then
  while IFS= read -r hit; do
    file="${hit%%:*}"
    rel="${file#"$root"/}"
    case "$rel" in docs/release-notes/*) continue ;; esac
    skip=0
    for ok in "${REMOVED_ALLOWED_FILES[@]}"; do
      [[ "$rel" == "$ok" ]] && skip=1
    done
    ((skip)) && continue
    text="${hit#*:*:}"
    if [[ "$text" == *"not in this release"* || "$text" == *"experimental"* ]]; then
      continue
    fi
    report "document mentions something removed from the release: $rel:${hit#*:}"
  done < <(grep -rnEI --include='*.md' --include='*.mdx' --include='*.json' -e "$combined" "${scan_roots[@]}" || true)
fi

if ((fail)); then
  echo "check-surface: the release surface is not fully proven" >&2
  exit 1
fi
echo "check-surface: ok ($(jq '[.commands[] | select(.hidden | not)] | length' "$surface") visible commands, $(jq '[.manifest[] | select(.status == "supported")] | length' "$surface") supported rows, $(jq '.pages | length' "$surface") pages, $(jq '.installers | length' "$surface") installers)"
