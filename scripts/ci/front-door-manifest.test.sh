#!/usr/bin/env bash
# Offline tests for front-door-manifest.sh: the manifest read from this
# repository carries the expected install commands, and a fixture whose tap
# name differs does not.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

passed=0
failed=0
expect() {
  local want="$1" name="$2"
  shift 2
  local status=0
  "$@" >"$work/out.log" 2>&1 || status=$?
  if { [[ "$want" == pass ]] && ((status == 0)); } || { [[ "$want" == fail ]] && ((status != 0)); }; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL: $name (exit $status)"
    sed 's/^/    /' "$work/out.log"
  fi
}

# matches_expected <manifest> <final|rc> <macos-published|none>
matches_expected() {
  jq -e --arg kind "$2" '
    .homebrew == {tap: "keylatch/tap", repo: "keylatch/homebrew-tap", formula: "keylatch", install: "brew install keylatch/tap/keylatch"}
    and .scoop == {bucket: "keylatch", repo: "keylatch/scoop", app: "keylatch",
      add: "scoop bucket add keylatch https://github.com/keylatch/scoop", install: "scoop install keylatch/keylatch"}
    and .winget == {id: "Keylatch.Keylatch", install: "winget install Keylatch.Keylatch"}
    and .docker.image == "ghcr.io/keylatch/keylatch"
    and .docker.platforms == ["linux/amd64", "linux/arm64"]
    and (.docker.tags == (if $kind == "final" then [.version, "latest"] else [.version] end))
    and .installScript.url == "https://raw.githubusercontent.com/keylatch/keylatch/\(.tag)/installers/install.sh"
    and .packages.deb == ["keylatch_\(.version)_linux_amd64.deb", "keylatch_\(.version)_linux_arm64.deb"]
    and .packages.rpm == ["keylatch_\(.version)_linux_amd64.rpm", "keylatch_\(.version)_linux_arm64.rpm"]
  ' "$1" >/dev/null
}
has_desktop() { jq -e --arg n "$2" 'any(.desktop[]; .name == $n and (.url | endswith("/" + $n)))' "$1" >/dev/null; }
no_desktop() { jq -e '.desktop == []' "$1" >/dev/null; }

assets() { bash "$repo/scripts/release/published-assets.sh" "$1" "$2" "$3" >"$work/pa-$1-$2.json"; echo "$work/pa-$1-$2.json"; }
gen() { bash "$here/front-door-manifest.sh" "$1" "$2" "$3"; }

final=$(assets v1.2.3 true false)
gen v1.2.3 "$final" "$work/final.json" >/dev/null
expect pass "the manifest read from the repository has the expected values" matches_expected "$work/final.json" final
expect pass "the published macOS installer is listed" has_desktop "$work/final.json" Keylatch_1.2.3_universal.dmg
expect pass "the Linux AppImage is listed" has_desktop "$work/final.json" Keylatch_1.2.3_amd64.AppImage
expect fail "an unpublished Windows installer is not listed" has_desktop "$work/final.json" Keylatch_1.2.3_x64-setup.exe

rc=$(assets v1.2.3-rc.1 false false)
gen v1.2.3-rc.1 "$rc" "$work/rc.json" >/dev/null
expect pass "a release candidate has no latest tag and no desktop installers" matches_expected "$work/rc.json" rc
expect pass "a release candidate lists no desktop installer" no_desktop "$work/rc.json"
expect fail "a malformed tag is refused" gen 1.2.3 "$final" "$work/bad.json"

# A copy of the sources with the tap renamed: the manifest it yields must differ.
fixture="$work/fixture"
mkdir -p "$fixture/.github/workflows" "$fixture/release-checks" "$fixture/src-tauri" "$fixture/installers"
cp "$repo/.goreleaser.yml" "$fixture/"
cp "$repo/.github/workflows/"{publish-packages,release,desktop-installers}.yml "$fixture/.github/workflows/"
cp "$repo/release-checks/"{lib,render-package-manifests}.sh "$fixture/release-checks/"
cp "$repo/src-tauri/tauri.conf.json" "$fixture/src-tauri/"
cp "$repo/installers/install.sh" "$fixture/installers/"
FRONT_DOOR_ROOT="$fixture" gen v1.2.3 "$final" "$work/same.json" >/dev/null
expect pass "an unmodified fixture matches" matches_expected "$work/same.json" final
sed -i 's|keylatch/homebrew-tap|keylatch/homebrew-taps|' "$fixture/.github/workflows/publish-packages.yml"
FRONT_DOOR_ROOT="$fixture" gen v1.2.3 "$final" "$work/wrong.json" >/dev/null
expect fail "a fixture with a wrong tap name does not match" matches_expected "$work/wrong.json" final

echo "front-door manifest: $passed passed, $failed failed"
((failed == 0))
