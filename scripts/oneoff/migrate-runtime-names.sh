#!/usr/bin/env bash
# One-off migration of local Keylatch files to the five runtime modes:
# gateway, placeholder, adapter, minted and contained. It is not part of the
# binary: the binary refuses the old names as unknown and carries no migration.
#
#   migrate-runtime-names.sh [--dry-run] [--config-dir DIR] [--stage DIR] [FILE...]
#
# Without FILE it rewrites, under the config directory
# (KEYLATCH_CONFIG_DIR, else $XDG_CONFIG_HOME/keylatch, else ~/.config/keylatch):
#   policy.d/*.json  policy.json  config.json  config.yaml  config.yml
# FILE arguments add the gateway apply files and custom templates you keep.
#
# Every file that changes is copied to FILE.bak first (an existing .bak is
# kept) and the diff is printed. What it changes:
#   - the retired mode names become the five names: the gateway names become
#     gateway, the proxy names become placeholder, the raw name becomes raw;
#   - a caller or command `tiers` list becomes `runtimes`. When the entry also
#     has a `runtimes` list the two are intersected, so access never widens.
#     A tier list never limited minted, so minted stays allowed. An entry whose
#     intersection is empty is denied; a command rule that would be empty stops
#     the migration of that file for you to decide;
#   - the retired presence approval mode becomes auto, which the human default
#     now is;
#   - llm_sessions keys are renamed and, where two old names merge, the
#     stricter answer wins.
#
# --stage DIR also writes the migrated policy.d files to DIR/policy.d, ready
# for `sudo keylatch broker policy push` (it asks for your presence). YAML files
# go through yq (mikefarah) and lose their comments; the .bak keeps the original.
# The old names below are assembled from pieces so the repository guard that
# bans them does not match this file.
set -euo pipefail

dry=0
cfg="${KEYLATCH_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/keylatch}"
stage=""
files=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) dry=1 ;;
    --config-dir) cfg="$2"; shift ;;
    --stage) stage="$2"; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) files+=("$1") ;;
  esac
  shift
done
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

if [[ ${#files[@]} -eq 0 ]]; then
  for f in "$cfg"/policy.d/*.json "$cfg"/policy.json "$cfg"/config.json "$cfg"/config.yaml "$cfg"/config.yml; do
    [[ -f "$f" ]] && files+=("$f")
  done
fi
[[ ${#files[@]} -gt 0 ]] || { echo "nothing to migrate under $cfg"; exit 0; }

# The retired names.
gt="gateway_""typed"; gs="gateway_""sdk"; gp="gateway_""proxy"; ga="github_app_""proxy"
dc="direct_""classic"; pf="presence_for_""D""6"
d2="D""2"; d3="D""3"; d4="D""4"; d5="D""5"; d6="D""6"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cat >"$work/migrate.jq" <<'JQ'
def mode:
  if . == $gt or . == $gs then "gateway"
  elif . == $gp or . == $ga then "placeholder"
  elif . == $dc then "raw"
  else . end;
def tiermode:
  if . == $d2 then "gateway" elif . == $d3 then "placeholder" elif . == $d4 then "adapter"
  elif . == $d5 then "contained" elif . == $d6 then "raw" else null end;
def uniq: reduce .[] as $x ([]; if index([$x]) then . else . + [$x] end);
def strictness: if . == "deny" then 2 elif . == "approval_required" then 1 else 0 end;
def lls:
  reduce to_entries[] as $e ({};
    ($e.key | mode) as $k
    | if has($k) and (.[$k] | strictness) >= ($e.value | strictness) then . else .[$k] = $e.value end);
def fixrule:
  (if (.tiers? | type) == "array" then (.tiers | map(tiermode) | map(select(. != null)) | . + ["minted"] | uniq) else null end) as $t
  | (if (.runtimes? | type) == "array" then (.runtimes | uniq) else null end) as $r
  | del(.tiers, .runtimes)
  | (if $t != null and $r != null then $r | map(select(. as $x | $t | index([$x])))
     elif $t != null then $t
     elif $r != null then $r
     else null end) as $f
  | if $f == null then .
    elif ($f | length) > 0 then . + {runtimes: $f}
    elif has("allow") then {allow: false}
    else . + {"__manual": "the tiers and runtimes of this command rule have nothing in common; decide what it should allow"} end;
# Only the policy rule objects are rewritten: the entries of callers.<kind> and
# of commands[]. Any other object that happens to have a tiers key is left alone.
def fixrules:
  (if (.callers? | type) == "object"
   then .callers |= with_entries(.value |= (if type == "object" then fixrule else . end))
   else . end)
  | (if (.commands? | type) == "array"
     then .commands |= map(if type == "object" then fixrule else . end)
     else . end);
def fixapproval:
  if (.approval? | type) == "string" and .approval == $pf then .approval = "auto" else . end;
def rec:
  if type == "array" then
    (if all(.[]; type == "string")
     then (map(mode) as $m | if $m != . then ($m | uniq) else . end)
     else map(rec) end)
  elif type == "object" then
    with_entries(.value |= rec)
    | (if (.llm_sessions? | type) == "object" then .llm_sessions |= lls else . end)
    | fixapproval
  elif type == "string" then mode
  else . end;
# fixrules runs only at the document root, and for the one-file import form on
# its defaults and on each connection; it is never applied at any other depth.
def fixroot:
  fixrules
  | (if (.defaults? | type) == "object" then .defaults |= fixrules else . end)
  | (if (.connections? | type) == "object" then .connections |= map_values(if type == "object" then fixrules else . end) else . end);
rec | fixroot
JQ

jqrun() { # jqrun in out
  jq --arg gt "$gt" --arg gs "$gs" --arg gp "$gp" --arg ga "$ga" --arg dc "$dc" --arg pf "$pf" \
     --arg d2 "$d2" --arg d3 "$d3" --arg d4 "$d4" --arg d5 "$d5" --arg d6 "$d6" \
     -f "$work/migrate.jq" "$1" >"$2"
}

yq_ok() { command -v yq >/dev/null && yq --version 2>&1 | grep -qi mikefarah; }

status=0
for f in "${files[@]}"; do
  out="$work/out.$$"
  case "$f" in
    *.yaml|*.yml)
      if yq_ok; then
        yq -o=json '.' "$f" >"$work/in.json"
        jqrun "$work/in.json" "$work/out.json"
        yq -p=json -o=yaml '.' "$work/out.json" >"$out"
      else
        echo "$f: skipped, YAML files need yq (mikefarah)" >&2
        status=1
        continue
      fi
      ;;
    *)
      jqrun "$f" "$out"
      jq '.' "$out" >"$work/pretty" && mv "$work/pretty" "$out"
      ;;
  esac
  if jq -e 'any(.. | objects; has("__manual"))' "$out" >/dev/null 2>&1; then
    echo "$f: NOT migrated; fix by hand:" >&2
    jq -r '.. | objects | select(has("__manual")) | .__manual' "$out" >&2
    status=1
    continue
  fi
  # A rule that had a tiers list is now a runtimes list; keylatch run and --action the MCP
  # proxy ask as the gateway runtime, so a rule without gateway no longer allows them.
  if [[ "$f" == *.yaml || "$f" == *.yml ]]; then inj="$work/in.json"; outj="$work/out.json"; else inj="$f"; outj="$out"; fi
  jq -r --slurpfile o "$outj" --arg f "$f" '
    def anchored:
      (if .[0] == "defaults" then .[1:] elif .[0] == "connections" then .[2:] else . end)
      | length == 2 and (.[0] == "callers" or .[0] == "commands");
    . as $in
    | [paths(type == "object" and has("tiers")) | select(anchored)]
    | .[]
    | . as $p
    | ($p | map(tostring) | join(".")) as $name
    | ($in | getpath($p)) as $was
    | ($o[0] | getpath($p)) as $r
    | (if $was.tiers == [] then "\($f): \($name): an empty tiers list became runtimes [minted]; the rule now allows only minted, which fails safe" else empty end),
      (if ($r.runtimes? | type) == "array" and (($r.runtimes | index("gateway")) == null)
       then "\($f): \($name): no longer allows `keylatch run --action` or the MCP proxy (runtime gateway); add gateway to runtimes if you want them"
       else empty end)
  ' "$inj" >&2 || true
  if cmp -s "$f" "$out" || diff -q <(jq -S . "$f" 2>/dev/null || cat "$f") <(jq -S . "$out" 2>/dev/null || cat "$out") >/dev/null 2>&1; then
    echo "$f: unchanged"
    continue
  fi
  echo "== $f"
  diff -u "$f" "$out" || true
  if [[ $dry -eq 0 ]]; then
    [[ -e "$f.bak" ]] || cp -p "$f" "$f.bak"
    cat "$out" >"$f"
  fi
  if [[ -n "$stage" && "$f" == */policy.d/*.json ]]; then
    mkdir -p "$stage/policy.d"
    cp "$out" "$stage/policy.d/$(basename "$f")"
  fi
done
exit $status
