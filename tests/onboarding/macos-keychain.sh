#!/usr/bin/env bash
# The test keychain of the macOS onboarding jobs.
#
#   macos-keychain.sh create   makes an unlocked keychain with a long lock
#                              timeout, in place of any an earlier step made,
#                              and records its path and password in files
#                              under $RUNNER_TEMP, readable by this user only.
#                              An item trusts only the program that created
#                              it, so a step that runs other programs than the
#                              last one needs a keychain of its own: otherwise
#                              reading an earlier item waits on a dialog no one
#                              can answer
#   macos-keychain.sh use      makes it the default keychain and the first of the
#                              search list for the shell it is run from, and
#                              unlocks it; run it in each step that needs it,
#                              because a hosted runner does not keep the default
#                              between steps
#   macos-keychain.sh remove   puts the login keychain back and deletes it
set -euo pipefail

dir="${RUNNER_TEMP:?RUNNER_TEMP is not set}"
path_file="$dir/keylatch-e2e.keychain.path"
pw_file="$dir/keylatch-e2e.keychain.pw"

case "${1:-}" in
  create)
    kc="$dir/keylatch-e2e.keychain-db"
    if [[ -e $kc ]]; then security delete-keychain "$kc"; fi
    pw="$(openssl rand -hex 24)"
    echo "::add-mask::$pw"
    (umask 077 && printf '%s' "$kc" >"$path_file" && printf '%s' "$pw" >"$pw_file")
    security create-keychain -p "$pw" "$kc"
    security set-keychain-settings -lut 21600 "$kc"
    ;;
  use)
    kc="$(<"$path_file")"
    pw="$(<"$pw_file")"
    existing=()
    while IFS= read -r line; do
      line="${line#"${line%%[![:space:]]*}"}"
      line="${line#\"}"
      line="${line%\"}"
      [[ -n $line && $line != "$kc" ]] && existing+=("$line")
    done < <(security list-keychains -d user)
    security list-keychains -d user -s "$kc" ${existing[@]+"${existing[@]}"}
    security default-keychain -d user -s "$kc"
    security unlock-keychain -p "$pw" "$kc"
    ;;
  remove)
    [[ -f $path_file ]] || exit 0
    kc="$(<"$path_file")"
    security default-keychain -d user -s "$HOME/Library/Keychains/login.keychain-db" || true
    security delete-keychain "$kc" || true
    rm -f "$path_file" "$pw_file"
    ;;
  *)
    echo "usage: macos-keychain.sh create|use|remove" >&2
    exit 2
    ;;
esac
