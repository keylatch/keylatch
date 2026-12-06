#!/usr/bin/env bash
# Fails when a run: script in a workflow or composite action expands inputs,
# event payload fields or the PR head ref directly. Pass such values through
# env: and read them as "$VAR" so the shell never parses them as code.
#
# release.yml may expand github.ref_name: its jobs run only for tags that an
# earlier job has validated.
#
# Usage: check-workflow-injection.sh [file...]   (default: every workflow and action)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

files=("$@")
if ((${#files[@]} == 0)); then
  shopt -s nullglob globstar
  files=(.github/workflows/*.yml .github/actions/**/action.yml)
fi

bad=0
for f in "${files[@]}"; do
  out=$(awk '
    function indent(s) { match(s, /^ */); return RLENGTH }
    {
      line = $0
      if (inrun) {
        if (line ~ /^[ ]*$/ || indent(line) > runind) {
          if (line ~ /\$\{\{[ ]*(inputs\.|github\.event\.|github\.head_ref)/) printf "%s:%d: %s\n", FILENAME, NR, line
          next
        }
        inrun = 0
      }
      if (match(line, /^[ -]*run:[ ]*/)) {
        rest = substr(line, RLENGTH + 1)
        runind = indent(line)
        if (line ~ /^[ ]*-/) { t = line; sub(/-.*/, "", t); runind = length(t) + 2 }
        if (rest ~ /^[|>][-+0-9]*[ ]*(#.*)?$/) { inrun = 1; next }
        if (rest ~ /\$\{\{[ ]*(inputs\.|github\.event\.|github\.head_ref)/) printf "%s:%d: %s\n", FILENAME, NR, line
      }
    }' "$f")
  if [[ -n "$out" ]]; then
    echo "$out"
    bad=1
  fi
done

if ((bad)); then
  echo "::error::a run: script expands an input, event field or head ref; move it to env: and use \"\$VAR\"" >&2
  exit 1
fi
echo "workflow injection check: ok (${#files[@]} files)"
