#!/usr/bin/env bash
# Fail when a CycloneDX SBOM lists a package whose licence is not on the allowlist.
#
# Usage:
#   scripts/ci/check-sbom-licences.sh [options] <sbom.cdx.json>
#
# Options (each defaults to the file of the same name next to this script):
#   --allowlist FILE      SPDX ids that are allowed, one per line
#   --unknown-allow FILE  packages whose licence the SBOM cannot record: "purl-prefix | reason"
#   --excluded-paths FILE source paths that are not shipped: "path-prefix | reason"
#   --exceptions FILE     reviewed exceptions: "scope | purl-prefix | spdx-id | reason"
#   --scope source|image  which exception scope applies (default: source)
#   --skip-purl PREFIX    skip packages whose purl starts with PREFIX (repeatable),
#                         for packages another scan already checks
#
# Rules, for every component that carries a package URL:
#   - each licence entry is an SPDX expression; "A OR B" needs one allowed side,
#     "A AND B" needs both, several entries on one package must all be allowed;
#   - an exception line allows one id for packages whose purl starts with the prefix
#     ("*" allows every id, and also a package that records none);
#   - a package with no licence, or with licence text syft could not identify
#     (recorded as "sha256:..."), fails unless an unknown-allow prefix matches it;
#   - a component found under an excluded path is skipped.
# Lines starting with # and blank lines are ignored in every list; CRLF is tolerated.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
allowlist="$here/licence-allowlist.txt"
unknown_allow="$here/licence-unknown-allow.txt"
excluded_paths="$here/licence-excluded-paths.txt"
exceptions="$here/licence-exceptions.txt"
scope=source
sbom=""
skip=()

while [ $# -gt 0 ]; do
  case "$1" in
    --allowlist) allowlist="${2:?--allowlist needs a file}"; shift 2 ;;
    --unknown-allow) unknown_allow="${2:?--unknown-allow needs a file}"; shift 2 ;;
    --excluded-paths) excluded_paths="${2:?--excluded-paths needs a file}"; shift 2 ;;
    --exceptions) exceptions="${2:?--exceptions needs a file}"; shift 2 ;;
    --scope) scope="${2:?--scope needs a value}"; shift 2 ;;
    --skip-purl) skip+=("${2:?--skip-purl needs a prefix}"); shift 2 ;;
    -*) echo "check-sbom-licences: unknown option $1" >&2; exit 2 ;;
    *) sbom="$1"; shift ;;
  esac
done

if [ -z "$sbom" ] || [ ! -f "$sbom" ]; then
  echo "check-sbom-licences: SBOM file not found: ${sbom:-<none>}" >&2
  exit 2
fi
case "$scope" in source | image) ;; *) echo "check-sbom-licences: scope must be source or image" >&2; exit 2 ;; esac
for f in "$allowlist" "$unknown_allow" "$excluded_paths" "$exceptions"; do
  [ -f "$f" ] || { echo "check-sbom-licences: list file not found: $f" >&2; exit 2; }
done

# Prints the non-comment lines of a list with CR removed and fields trimmed
# around the | separators, as a JSON array of arrays.
list_json() {
  tr -d '\r' <"$1" | jq -R -s '
    split("\n")
    | map(sub("^\\s+"; "") | select(length > 0 and (startswith("#") | not)))
    | map(split("|") | map(sub("^\\s+"; "") | sub("\\s+$"; "")))'
}

allow_json=$(list_json "$allowlist" | jq 'map(.[0])')
unknown_json=$(list_json "$unknown_allow" | jq 'map(.[0])')
excluded_json=$(list_json "$excluded_paths" | jq 'map(.[0])')
exceptions_json=$(list_json "$exceptions")
skip_json=$(jq -n '$ARGS.positional' --args ${skip[@]+"${skip[@]}"})

out="$(mktemp)"
trap 'rm -f "$out"' EXIT

jq -r -n \
  --slurpfile sbom "$sbom" \
  --argjson allow "$allow_json" \
  --argjson unknown "$unknown_json" \
  --argjson excluded "$excluded_json" \
  --argjson exceptions "$exceptions_json" \
  --argjson skip "$skip_json" \
  --arg scope "$scope" '
  def entry_text: .license.id // .license.name // .expression // "";
  def path_of: ([.properties[]? | select(.name == "syft:location:0:path") | .value] | .[0]) // "";
  def has_prefix($list; $s): any($list[]; . as $p | $s | startswith($p));
  def exception_ids($purl):
    [$exceptions[] | . as $e | select($e[0] == $scope and ($purl | startswith($e[1]))) | $e[2]];
  def term_ok($ids): . as $t | ($allow | index($t)) != null or ($ids | index($t)) != null or ($ids | index("*")) != null;
  def expr_ok($ids):
    gsub("[()]"; " ") | gsub("(?i)\\s+or\\s+"; " OR ") | split(" OR ")
    | any(.[]; gsub("(?i)\\s+and\\s+"; " AND ") | split(" AND ")
        | all(.[]; sub("^\\s+"; "") | sub("\\s+$"; "") | term_ok($ids)));
  [ $sbom[0].components[]?
    | select((.purl // "") != "" and (.type == "library" or .type == "application" or .type == "framework"))
    | select(has_prefix($skip; .purl) | not)
    | . as $c
    | ($c | path_of) as $path
    | select(has_prefix($excluded; $path) | not)
    | ([$c.licenses[]? | entry_text | select(length > 0)]) as $all
    | ([$all[] | select(startswith("sha256:"))]) as $opaque
    | ([$all[] | select(startswith("sha256:") | not)]) as $ids
    | (exception_ids($c.purl)) as $ex
    | (has_prefix($unknown; $c.purl) or ($ex | index("*")) != null) as $unknown_ok
    | ( [ $ids[] | select(expr_ok($ex) | not) | "disallowed licence \(.)" ]
        + (if ($ids | length) == 0 and ($opaque | length) == 0 and ($unknown_ok | not)
           then ["no licence recorded"] else [] end)
        + (if ($opaque | length) > 0 and ($unknown_ok | not)
           then ["licence text not identified"] else [] end) ) as $why
    | select($why | length > 0)
    | "\($c.purl)\t\($why | join("; "))"
  ] | sort | .[]' >"$out" || { echo "check-sbom-licences: could not read $sbom" >&2; exit 2; }

total=$(jq '[.components[]? | select((.purl // "") != "")] | length' "$sbom")
if [ -s "$out" ]; then
  echo "check-sbom-licences: $(wc -l <"$out" | tr -d ' ') package(s) of $total fail the licence policy in $sbom:" >&2
  sed 's/^/  /' "$out" >&2
  echo "Allow a package only after reading its licence: see the lists next to scripts/ci/check-sbom-licences.sh." >&2
  exit 1
fi
echo "check-sbom-licences: $total packages checked in $sbom, all within the licence policy"
