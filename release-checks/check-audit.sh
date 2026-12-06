#!/usr/bin/env bash
# Gate on the security audit report.
#
#   check-audit.sh [--lint] [report.md]   default: release-checks/audit/0.1.0-audit.md
#
# The report holds a findings table with the header
#   | ID | Severity | Area | Title | Status | Resolution |
# Fails (non-zero, offending rows printed) when the file or table is missing,
# a severity or status is unknown, a critical or high row is not fixed, a fixed
# row has no resolution, or an accepted row does not cite known-limitations.
#
# --lint checks the table's shape and values but only warns about critical or
# high rows that are not fixed yet; CI uses it so pull requests are not blocked
# while a finding is being fixed. The release job runs without it.
#
# With no report argument and RELEASE_AUDIT_OPTIONAL=1, an absent default report is
# skipped with a message instead of failing.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
default="$here/audit/0.1.0-audit.md"
optional=0
lint=0
if [[ "${1:-}" == --lint ]]; then
  lint=1
  shift
fi
if (($# == 0)); then
  report="$default"
  [[ "${RELEASE_AUDIT_OPTIONAL:-}" == 1 ]] && optional=1
else
  report="$1"
fi

if [[ ! -f "$report" ]]; then
  if ((optional)); then
    echo "audit gate: skipped, $report does not exist (RELEASE_AUDIT_OPTIONAL=1)"
    exit 0
  fi
  echo "::error::audit report not found: $report" >&2
  exit 1
fi

awk -F'|' -v lint="$lint" '
  function trim(s) { gsub(/^[ \t\r]+|[ \t\r]+$/, "", s); return s }
  function bad(msg) { printf "%d: %s\n    %s\n", NR, msg, $0 > "/dev/stderr"; fails++ }
  /^[ \t]*\|/ {
    if (!intable) {
      if (trim($2) == "ID" && trim($3) == "Severity" && trim($4) == "Area" && trim($5) == "Title" && trim($6) == "Status" && trim($7) == "Resolution" && trim($8) == "") {
        intable = 1; seen = 1
      }
      next
    }
    if ($0 ~ /^[ \t]*\|[ \t:-]+\|/) next
    rows++
    id = trim($2); sev = trim($3); st = trim($6); res = trim($7)
    if (id == "") bad("empty ID")
    if (sev !~ /^(critical|high|medium|low|info)$/) bad("unknown severity \"" sev "\"")
    if (st !~ /^(fixed|accepted|open|routed)$/) bad("unknown status \"" st "\"")
    if ((sev == "critical" || sev == "high") && st != "fixed") {
      if (lint) { printf "%d: warning: %s finding is not fixed: %s\n", NR, sev, id > "/dev/stderr"; pending++ }
      else bad(sev " finding is not fixed")
    }
    if (st == "fixed" && res == "") bad("fixed finding has no resolution")
    if (st == "accepted" && res !~ /known-limitations/) bad("accepted finding does not reference known-limitations")
    next
  }
  { intable = 0 }
  END {
    if (!seen) { print "::error::no findings table (| ID | Severity | Area | Title | Status | Resolution |) in " FILENAME > "/dev/stderr"; exit 1 }
    if (fails) { printf "audit gate: %d problem(s) in %d row(s)\n", fails, rows > "/dev/stderr"; exit 1 }
    if (pending) { printf "audit gate: format ok (%d findings), %d critical or high not fixed yet\n", rows, pending; exit 0 }
    printf "audit gate: ok (%d findings)\n", rows
  }
' "$report"
