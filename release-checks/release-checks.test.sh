#!/usr/bin/env bash
# Offline tests for the release check scripts.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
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

# tag-on-main
repo="$work/repo"
git init -q -b main "$repo"
g() { git -C "$repo" -c user.name=t -c user.email=t@example.com "$@"; }
g commit -q --allow-empty -m base
g tag v1.0.0
g switch -q -c release/v1.0.1
g commit -q --allow-empty -m "release-only fix"
g tag -a v1.0.1 -m annotated
g switch -q main
g commit -q --allow-empty -m later
on_main() { (cd "$repo" && bash "$here/tag-on-main.sh" "$@"); }
expect pass "tag on main" on_main v1.0.0 main
expect fail "tag on release branch" on_main v1.0.1 main
expect fail "unknown tag" on_main v9.9.9 main
expect fail "malformed tag" on_main 1.0.0 main
expect fail "unknown base" on_main v1.0.0 origin/missing

# required-checks-passed
runs="$work/runs"
mkdir -p "$runs"
run() { jq -n --arg c "$1" --arg t "$2" --arg s "${3:-completed}" '{status: $s, conclusion: $c, completed_at: $t}'; }
fixture() {
  local name="$1"
  shift
  jq -s '{check_runs: .}' <(for r in "$@"; do echo "$r"; done) >"$runs/$name.json"
}
fixture a "$(run failure 2026-01-01T00:00:00Z)" "$(run success 2026-01-02T00:00:00Z)"
fixture b "$(run success 2026-01-01T00:00:00Z)" "$(run failure 2026-01-02T00:00:00Z)"
fixture c "$(run null 2026-01-03T00:00:00Z in_progress)" "$(run success 2026-01-01T00:00:00Z)"
fixture d
fixture e "$(run success 2026-01-01T00:00:00Z)" "$(run cancelled 2026-01-02T00:00:00Z)"
fixture f "$(run cancelled 2026-01-01T00:00:00Z)" "$(run success 2026-01-02T00:00:00Z)"
fixture g "$(run cancelled 2026-01-01T00:00:00Z)"
sha=0123456789abcdef0123456789abcdef01234567
checks() { REQUIRED_CHECKS="$1" CHECK_RUNS_DIR="$runs" bash "$here/required-checks-passed.sh" "$sha"; }
expect pass "latest run succeeded" checks "a"
expect fail "latest run failed" checks "b"
expect pass "in-progress rerun ignored" checks "c"
expect fail "check never ran" checks "d"
expect fail "latest run cancelled" checks "e"
expect pass "superseded cancelled run ignored" checks "f"
expect fail "only a cancelled run" checks "g"
expect fail "one of several failed" checks "a b c"
protected_runs="$work/protected-runs"
mkdir -p "$protected_runs"
while IFS= read -r name; do
  jq -s '{check_runs: .}' <(run success 2026-01-01T00:00:00Z) >"$protected_runs/$name.json"
done < <(jq -r '.required_status_checks.contexts[]' "$here/../.github/branch-protection.json")
expect pass "default checks come from branch protection" env CHECK_RUNS_DIR="$protected_runs" bash "$here/required-checks-passed.sh" "$sha"
rm "$protected_runs/coverage.json"
expect fail "coverage is a required check" env CHECK_RUNS_DIR="$protected_runs" bash "$here/required-checks-passed.sh" "$sha"
expect fail "short sha rejected" bash "$here/required-checks-passed.sh" 0123abc

# verify-release-assets and render-package-manifests
tag=v1.2.3
rel="$work/release"
mkdir -p "$rel"
make_release() {
  rm -rf "$rel" && mkdir -p "$rel"
  local p ext
  for p in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64 windows_amd64 windows_arm64; do
    ext=tar.gz
    [[ $p == windows_* ]] && ext=zip
    echo "$p" >"$rel/keylatch_1.2.3_${p}.${ext}"
  done
  echo testendpoint >"$rel/keylatch-testendpoint_1.2.3_linux_amd64.tar.gz"
  (cd "$rel" && sha256sum keylatch_1.2.3_* keylatch-testendpoint_1.2.3_* >keylatch-1.2.3_checksums.txt)
  echo '{}' >"$rel/keylatch-${tag}.cdx.json"
  echo '{}' >"$rel/keylatch-${tag}.spdx.json"
  echo '{}' >"$rel/keylatch-${tag}-provenance.intoto.jsonl"
  local f
  for f in "$rel"/keylatch_1.2.3_* "$rel"/keylatch-testendpoint_1.2.3_* "$rel"/keylatch-1.2.3_checksums.txt "$rel"/*.cdx.json "$rel"/*.spdx.json; do
    touch "$f.sig" "$f.pem"
  done
}
assets() { bash "$here/verify-release-assets.sh" --presence-only "$rel" "$tag"; }
make_release
expect pass "complete release" assets
rm "$rel/keylatch_1.2.3_linux_arm64.tar.gz.sig"
expect fail "missing archive signature" assets
make_release
for pkg in amd64.deb amd64.rpm arm64.deb arm64.rpm; do
  echo "$pkg" >"$rel/keylatch_1.2.3_linux_${pkg}"
  touch "$rel/keylatch_1.2.3_linux_${pkg}.sig" "$rel/keylatch_1.2.3_linux_${pkg}.pem"
done
(cd "$rel" && sha256sum keylatch_1.2.3_linux_*.deb keylatch_1.2.3_linux_*.rpm >>keylatch-1.2.3_checksums.txt)
expect pass "complete release with Linux packages" assets
rm "$rel/keylatch_1.2.3_linux_arm64.rpm.sig"
expect fail "missing package signature" assets
make_release
expect pass "no packages and none listed" assets
expect fail "packages required but absent" bash "$here/verify-release-assets.sh" --presence-only --require-packages "$rel" "$tag"
front_door() { bash "$here/verify-release-assets.sh" --presence-only --require-front-door "$rel" "$tag"; }
expect fail "front-door.json required but absent" front_door
echo '{}' >"$rel/front-door.json"
expect fail "front-door.json without signature" front_door
expect fail "unsigned front-door.json even when not required" assets
touch "$rel/front-door.json.sig"
expect fail "front-door.json without certificate" front_door
touch "$rel/front-door.json.pem"
expect pass "signed front-door.json" front_door
make_release
rm "$rel/keylatch-testendpoint_1.2.3_linux_amd64.tar.gz.sig"
expect fail "missing test endpoint signature" assets
make_release
grep -v testendpoint "$rel/keylatch-1.2.3_checksums.txt" >"$rel/trimmed.txt" && mv "$rel/trimmed.txt" "$rel/keylatch-1.2.3_checksums.txt"
expect fail "test endpoint archive not in the checksums" assets
make_release
rm "$rel/keylatch-${tag}-provenance.intoto.jsonl"
expect fail "missing provenance" assets
make_release
rm "$rel/keylatch-${tag}.spdx.json.pem"
expect fail "missing SPDX certificate" assets
make_release
echo tampered >>"$rel/keylatch_1.2.3_darwin_arm64.tar.gz"
expect fail "archive does not match checksums" assets
make_release
echo '{}' >"$rel/Keylatch_1.2.3_amd64.AppImage"
expect fail "unsigned desktop bundle" assets
touch "$rel/Keylatch_1.2.3_amd64.AppImage.sig" "$rel/Keylatch_1.2.3_amd64.AppImage.pem"
expect fail "desktop bundle without desktop checksums" assets
(cd "$rel" && sha256sum Keylatch_1.2.3_amd64.AppImage >keylatch-desktop-1.2.3_checksums.txt)
touch "$rel/keylatch-desktop-1.2.3_checksums.txt.sig" "$rel/keylatch-desktop-1.2.3_checksums.txt.pem"
expect pass "signed desktop bundle" assets
desktop_assets() { bash "$here/verify-release-assets.sh" --presence-only --require-desktop "$rel" "$tag"; }
expect fail "required desktop installers incomplete" desktop_assets
for i in Keylatch_1.2.3_universal.dmg Keylatch_1.2.3_x64-setup.exe Keylatch_1.2.3_amd64.deb Keylatch-1.2.3-1.x86_64.rpm; do
  echo "$i" >"$rel/$i"
  touch "$rel/$i.sig" "$rel/$i.pem"
done
expect fail "installers missing from desktop checksums" desktop_assets
(cd "$rel" && sha256sum Keylatch* >keylatch-desktop-1.2.3_checksums.txt)
expect pass "every desktop installer signed and checksummed" desktop_assets
echo tampered >>"$rel/Keylatch-1.2.3-1.x86_64.rpm"
expect fail "installer does not match desktop checksums" desktop_assets
make_release
expect fail "required desktop installers absent" desktop_assets
echo '{}' >"$rel/keylatch-${tag}.json"
touch "$rel/keylatch-${tag}.json.sig"
expect fail "release manifest without certificate" assets
make_release
expect fail "malformed tag" bash "$here/verify-release-assets.sh" --presence-only "$rel" 1.2.3

# published-assets.json: one switch per platform, and nothing else moves
pa() { bash "$here/../scripts/release/published-assets.sh" "$@"; }
changed() { # platforms whose entries differ between two renderings
  jq -n --argjson a "$1" --argjson b "$2" '[range(0; $a | length) | select($a[.] != $b[.]) | $a[.].platform] | unique | join(",")' -r
}
expect pass "published-assets renders valid JSON" bash -c "'$here/../scripts/release/published-assets.sh' v1.2.3 false false | jq -e 'length == 6' >/dev/null"
expect fail "published-assets rejects a malformed tag" pa 1.2.3 false false
expect pass "both switches off: nothing but the CLI and Linux app" bash -c "[[ \"\$(bash '$here/../scripts/release/published-assets.sh' v1.2.3 false false | jq -c '[.[] | select(.published) | .platform + \":\" + .artefact]')\" == '[\"darwin:cli\",\"linux:cli\",\"linux:desktop\",\"windows:cli\"]' ]]"
expect pass "flipping the macOS switch changes only darwin" bash -c "[[ \"\$(jq -n -r --argjson a \"\$(bash '$here/../scripts/release/published-assets.sh' v1.2.3 false false)\" --argjson b \"\$(bash '$here/../scripts/release/published-assets.sh' v1.2.3 true false)\" '[range(0; \$a | length) | select(\$a[.] != \$b[.]) | \$a[.].platform] | unique | join(\",\")')\" == darwin ]]"
expect pass "flipping the Windows switch changes only windows" bash -c "[[ \"\$(jq -n -r --argjson a \"\$(bash '$here/../scripts/release/published-assets.sh' v1.2.3 false false)\" --argjson b \"\$(bash '$here/../scripts/release/published-assets.sh' v1.2.3 false true)\" '[range(0; \$a | length) | select(\$a[.] != \$b[.]) | \$a[.].platform] | unique | join(\",\")')\" == windows ]]"
expect pass "macOS switch publishes and signs the macOS app" bash -c "bash '$here/../scripts/release/published-assets.sh' v1.2.3 true false | jq -e '.[] | select(.platform == \"darwin\" and .artefact == \"desktop\") | .published and .signed' >/dev/null"
expect pass "a prerelease publishes no desktop app" bash -c "bash '$here/../scripts/release/published-assets.sh' v1.2.3-rc.1 true true | jq -e '[.[] | select(.artefact == \"desktop\") | .published] | any | not' >/dev/null"
# --compact is what a release build passes as one single-quoted -X ldflags field.
ldflag_safe() { # every switch state: one line, no whitespace or single quote, same list
  local mac win compact
  for mac in true false; do
    for win in true false; do
      compact="$(pa --compact v1.2.3 "$mac" "$win")" || return 1
      [[ "$compact" != *[[:space:]]* && "$compact" != *"'"* ]] || return 1
      [[ "$(jq -c . <<<"$compact")" == "$(pa v1.2.3 "$mac" "$win" | jq -c .)" ]] || return 1
    done
  done
}
expect pass "published-assets --compact is safe as one -X ldflags field" ldflag_safe
expect fail "published-assets --compact still rejects a malformed tag" pa --compact 1.2.3 false false
goreleaser_ldflag_ok() {
  grep -qF -- "-X 'github.com/keylatch/keylatch/internal/onboarding.PublishedAssetsJSON={{ index .Env \"PUBLISHED_ASSETS_JSON\" }}'" "$here/../.goreleaser.yml" &&
    grep -q 'published-assets.sh --compact' "$here/../.github/workflows/release.yml" &&
    grep -q "onboarding.PublishedAssetsJSON=\$assets" "$here/../.github/workflows/darwin-cli.yml" &&
    grep -q "onboarding.PublishedAssetsJSON=\$assets" "$here/../.github/workflows/windows-cli.yml"
}
expect pass "every keylatch release build sets PublishedAssetsJSON" goreleaser_ldflag_ok

# verify-release-assets with published-assets.json, both switch states
fakepe() { # fakepe FILE SIGNED(0|1): a 64-bit PE header, with a certificate table when signed
  head -c 320 /dev/zero >"$1"
  printf 'MZ' | dd of="$1" bs=1 seek=0 conv=notrunc status=none
  printf '\200' | dd of="$1" bs=1 seek=60 conv=notrunc status=none
  printf '\013\002' | dd of="$1" bs=1 seek=152 conv=notrunc status=none
  if (($2)); then printf '\010' | dd of="$1" bs=1 seek=300 conv=notrunc status=none; fi
}
make_pa_release() { # make_pa_release MACOS WINDOWS CLI_EXE_SIGNED [installers: dmg setup] (HELPER_SIGNED overrides the helper)
  local mac="$1" win="$2" cli_signed="$3" i
  shift 3
  make_release
  mkdir -p "$work/zipdir"
  rm -f "$work"/zipdir/*
  fakepe "$work/zipdir/keylatch.exe" "$cli_signed"
  fakepe "$work/zipdir/keylatchd.exe" "$cli_signed"
  fakepe "$work/zipdir/docker-credential-keylatch.exe" "${HELPER_SIGNED:-$cli_signed}"
  for i in amd64 arm64; do
    rm "$rel/keylatch_1.2.3_windows_${i}.zip"
    (cd "$work/zipdir" && zip -q "$rel/keylatch_1.2.3_windows_${i}.zip" keylatch.exe keylatchd.exe docker-credential-keylatch.exe)
  done
  (cd "$rel" && sha256sum keylatch_1.2.3_* keylatch-testendpoint_1.2.3_* >keylatch-1.2.3_checksums.txt)
  pa "$tag" "$mac" "$win" >"$rel/published-assets.json"
  for i in Keylatch_1.2.3_amd64.AppImage Keylatch_1.2.3_amd64.deb Keylatch-1.2.3-1.x86_64.rpm; do echo "$i" >"$rel/$i"; done
  for i in "$@"; do
    case "$i" in
      dmg) echo dmg >"$rel/Keylatch_1.2.3_universal.dmg" ;;
      setup) fakepe "$rel/Keylatch_1.2.3_x64-setup.exe" 1 ;;
      unsigned-setup) fakepe "$rel/Keylatch_1.2.3_x64-setup.exe" 0 ;;
    esac
  done
  (cd "$rel" && sha256sum Keylatch* >keylatch-desktop-1.2.3_checksums.txt)
  for f in "$rel"/keylatch_1.2.3_* "$rel"/Keylatch* "$rel"/keylatch-desktop-1.2.3_checksums.txt "$rel"/published-assets.json; do
    [[ -f "$f" && "$f" != *.sig && "$f" != *.pem ]] && touch "$f.sig" "$f.pem"
  done
}
pa_assets() { env RELEASE_MACOS_SIGNED="$1" RELEASE_WINDOWS_SIGNED="$2" bash "$here/verify-release-assets.sh" --presence-only --require-published-assets "$rel" "$tag"; }
make_pa_release false false 0
expect pass "switches off: CLI and Linux app only, nothing signed is checked" pa_assets false false
make_pa_release false false 0 dmg
expect fail "switch off: an unsigned macOS app is published" pa_assets false false
make_pa_release false false 0 setup
expect fail "switch off: a Windows installer is published" pa_assets false false
make_pa_release true false 0 dmg
expect pass "macOS switch on: the macOS app is published" pa_assets true false
make_pa_release true false 0
expect fail "macOS switch on: the macOS app is missing" pa_assets true false
make_pa_release false true 1 setup
expect pass "Windows switch on: signed executables and installer" pa_assets false true
make_pa_release false true 0 setup
expect fail "Windows switch on: unsigned executables in the archive" pa_assets false true
make_pa_release false true 1 unsigned-setup
expect fail "Windows switch on: unsigned installer" pa_assets false true
HELPER_SIGNED=0 make_pa_release false true 1 setup
expect fail "Windows switch on: unsigned Docker credential helper in the archive" pa_assets false true
make_pa_release true true 1 dmg setup
expect pass "both switches on" pa_assets true true
make_pa_release false false 0
expect fail "the switch says on but the file was rendered with it off" pa_assets true false
echo '[]' >"$rel/published-assets.json"
expect fail "published-assets.json does not match any switch state" bash "$here/verify-release-assets.sh" --presence-only "$rel" "$tag"
make_pa_release false false 0
rm "$rel/published-assets.json"
expect fail "published-assets.json required but absent" pa_assets false false
make_pa_release false false 0
rm "$rel/published-assets.json.sig"
expect fail "published-assets.json without a signature" pa_assets false false
make_pa_release false false 0
jq '(.[] | select(.platform == "linux" and .artefact == "desktop") | .published) = false' "$rel/published-assets.json" >"$work/pa.json"
cp "$work/pa.json" "$rel/published-assets.json"
expect fail "an installer that the file says is not published" pa_assets false false

# verify-darwin-signing against stub macOS tools
stubs="$work/stubs"
mkdir -p "$stubs" "$work/darwin/arm64" "$work/darwin/amd64"
cat >"$stubs/codesign" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  "") echo "usage: codesign -s identity [-fv] path ...${STUB_CHECK_NOTARIZATION:+ --check-notarization}" >&2; exit 2 ;;
  *-dv*)
    printf 'Identifier=dev.keylatch.%s\nCodeDirectory v=20500 flags=%s hashes=1\nTeamIdentifier=%s\n' \
      "${STUB_IDENTIFIER:-$(basename "${@: -1}")}" "${STUB_FLAGS:-0x10000(runtime)}" "${STUB_TEAM:-ABCDE12345}" >&2 ;;
  *"-d -r-"*)
    echo "Executable=${*: -1}"
    sed 's/ exists/ \/* exists *\//' "${STUB_REQ:?}" ;;
  *--verify*) exit "${STUB_VERIFY_RC:-0}" ;;
esac
STUB
cat >"$stubs/lipo" <<'STUB'
#!/usr/bin/env bash
if [[ -n "${STUB_ARCH:-}" ]]; then echo "$STUB_ARCH"; elif [[ "$2" == */arm64/* ]]; then echo arm64; else echo x86_64; fi
STUB
cat >"$stubs/go" <<'STUB'
#!/usr/bin/env bash
printf '%s: go1.27.4\n\tbuild\tCGO_ENABLED=%s\n' "$3" "${STUB_CGO:-1}"
STUB
cat >"$stubs/spctl" <<'STUB'
#!/usr/bin/env bash
echo "$3: accepted"
echo "source=${STUB_SOURCE:-Notarized Developer ID}"
STUB
chmod +x "$stubs"/*
for a in arm64 amd64; do for b in keylatch keylatchd docker-credential-keylatch; do echo "$a $b" >"$work/darwin/$a/$b"; done; done
sed 's/\$APPLE_TEAM_ID/ABCDE12345/' "$here/../packaging/macos/designated.req" >"$work/designated.req"
darwin() { env PATH="$stubs:$PATH" APPLE_TEAM_ID=ABCDE12345 DESIGNATED_REQ="$work/designated.req" STUB_REQ="$work/designated.req" "$@" bash "$here/verify-darwin-signing.sh" "${DARWIN_ARGS[@]}"; }
DARWIN_ARGS=("$work/darwin")
expect pass "signed macOS binaries verify" darwin
expect fail "codesign verification fails" darwin STUB_VERIFY_RC=1
expect fail "no hardened runtime" darwin STUB_FLAGS=0x2
expect fail "wrong team" darwin STUB_TEAM=ZZZZZ99999
expect fail "wrong identifier" darwin STUB_IDENTIFIER=other
expect fail "wrong architecture" darwin STUB_ARCH=arm64
expect fail "built without cgo" darwin STUB_CGO=0
echo "designated => anchor apple generic" >"$work/other.req"
expect fail "different designated requirement" env DESIGNATED_REQ="$work/other.req" PATH="$stubs:$PATH" APPLE_TEAM_ID=ABCDE12345 STUB_REQ="$work/designated.req" bash "$here/verify-darwin-signing.sh" "$work/darwin"
DARWIN_ARGS=(--notarization "$work/darwin")
expect pass "notarized through Gatekeeper's install assessment" darwin
expect fail "Gatekeeper does not report a notarized source" darwin STUB_SOURCE="Developer ID"
expect pass "notarized through codesign --check-notarization" darwin STUB_CHECK_NOTARIZATION=1
expect fail "codesign --check-notarization rejects" darwin STUB_CHECK_NOTARIZATION=1 STUB_VERIFY_RC=1
DARWIN_ARGS=(--sidecar "$work/darwin/arm64/keylatch")
expect pass "the bundled keylatch verifies" darwin STUB_ARCH="arm64 x86_64"
expect fail "the bundled keylatch has one architecture" darwin STUB_ARCH=arm64
expect fail "the bundled keylatch has another identifier" darwin STUB_ARCH="arm64 x86_64" STUB_IDENTIFIER=other
expect fail "the bundled keylatch is not hardened" darwin STUB_ARCH="arm64 x86_64" STUB_FLAGS=0x2
DARWIN_ARGS=(--sidecar "$work/darwin/arm64/docker-credential-keylatch")
expect fail "only keylatch and keylatchd are bundled" darwin STUB_ARCH="arm64 x86_64"
DARWIN_ARGS=(--sidecar "$work/darwin/arm64/keylatchd")
expect pass "the bundled keylatchd verifies" darwin STUB_ARCH="arm64 x86_64"
rm "$work/darwin/amd64/keylatchd"
DARWIN_ARGS=("$work/darwin")
expect fail "a binary is missing" darwin
echo "amd64 keylatchd" >"$work/darwin/amd64/keylatchd"
rm "$work/darwin/arm64/docker-credential-keylatch"
expect fail "the Docker credential helper is missing" darwin

out="$work/manifests"
make_release
render() { bash "$here/render-package-manifests.sh" "$tag" "$rel/keylatch-1.2.3_checksums.txt" "$out"; }
expect pass "render manifests" render
formula_ok() {
  local sha
  sha=$(awk '$2 == "keylatch_1.2.3_darwin_arm64.tar.gz" { print $1 }' "$rel/keylatch-1.2.3_checksums.txt")
  grep -q "releases/download/v1.2.3/keylatch_1.2.3_darwin_arm64.tar.gz" "$out/keylatch.rb" &&
    grep -q "sha256 \"$sha\"" "$out/keylatch.rb" &&
    grep -q 'version "1.2.3"' "$out/keylatch.rb"
}
expect pass "formula points at the release" formula_ok
scoop_ok() {
  local sha
  sha=$(awk '$2 == "keylatch_1.2.3_windows_amd64.zip" { print $1 }' "$rel/keylatch-1.2.3_checksums.txt")
  [[ "$(jq -r '.architecture."64bit".hash' "$out/keylatch.json")" == "$sha" ]] &&
    [[ "$(jq -r '.version' "$out/keylatch.json")" == "1.2.3" ]]
}
expect pass "scoop manifest points at the release" scoop_ok
formula_bins_ok() { grep -q 'bin.install "keylatch", "keylatchd", "docker-credential-keylatch"' "$out/keylatch.rb" && ! grep -q completion "$out/keylatch.rb"; }
expect pass "formula installs all three binaries" formula_bins_ok
scoop_arm_ok() {
  local sha
  sha=$(awk '$2 == "keylatch_1.2.3_windows_arm64.zip" { print $1 }' "$rel/keylatch-1.2.3_checksums.txt")
  [[ "$(jq -r '.architecture.arm64.hash' "$out/keylatch.json")" == "$sha" ]] &&
    [[ "$(jq -c '.bin' "$out/keylatch.json")" == '["keylatch.exe","keylatchd.exe","docker-credential-keylatch.exe"]' ]]
}
expect pass "scoop manifest covers arm64 and all three binaries" scoop_arm_ok
winget_ok() {
  local inst="$out/winget/Keylatch.Keylatch.installer.yaml" sha
  sha=$(awk '$2 == "keylatch_1.2.3_windows_arm64.zip" { print toupper($1) }' "$rel/keylatch-1.2.3_checksums.txt")
  [[ -f "$out/winget/Keylatch.Keylatch.yaml" && -f "$out/winget/Keylatch.Keylatch.locale.en-US.yaml" ]] &&
    grep -q '^PackageVersion: 1.2.3$' "$inst" &&
    grep -q '^NestedInstallerType: portable$' "$inst" &&
    grep -q "InstallerSha256: $sha" "$inst" &&
    grep -q 'releases/download/v1.2.3/keylatch_1.2.3_windows_amd64.zip' "$inst" &&
    grep -q '^Publisher: Michalicka Consulting s.r.o.$' "$out/winget/Keylatch.Keylatch.locale.en-US.yaml"
}
expect pass "winget manifests point at both windows archives" winget_ok
grep -v windows_amd64 "$rel/keylatch-1.2.3_checksums.txt" >"$work/partial.txt"
expect fail "render without windows archive" bash "$here/render-package-manifests.sh" "$tag" "$work/partial.txt" "$work/partial"
grep -v windows_arm64 "$rel/keylatch-1.2.3_checksums.txt" >"$work/partial-arm.txt"
expect fail "render without the windows arm64 archive" bash "$here/render-package-manifests.sh" "$tag" "$work/partial-arm.txt" "$work/partial-arm"

# push-package-manifest against a local bare repository
remote="$work/remote"
git init -q --bare -b main "$remote/keylatch/homebrew-tap.git"
seed="$work/seed"
git clone -q "$remote/keylatch/homebrew-tap.git" "$seed" 2>/dev/null
echo old >"$seed/keylatch.rb"
git -C "$seed" -c user.name=t -c user.email=t@example.com add keylatch.rb
git -C "$seed" -c user.name=t -c user.email=t@example.com commit -qm seed
git -C "$seed" push -q origin HEAD:main
push() { PUSH_TOKEN=test PACKAGE_REPO_BASE="file://$remote" bash "$here/push-package-manifest.sh" keylatch/homebrew-tap keylatch.rb "$out/keylatch.rb" "$tag"; }
expect pass "push manifest" push
pushed_ok() { cmp -s <(git -C "$remote/keylatch/homebrew-tap.git" show main:keylatch.rb) "$out/keylatch.rb"; }
expect pass "tap holds the rendered formula" pushed_ok
commits_before=$(git -C "$remote/keylatch/homebrew-tap.git" rev-list --count main)
expect pass "unchanged manifest push" push
unchanged_ok() { [[ "$(git -C "$remote/keylatch/homebrew-tap.git" rev-list --count main)" == "$commits_before" ]]; }
expect pass "unchanged manifest adds no commit" unchanged_ok
expect fail "push without token" env -u PUSH_TOKEN PACKAGE_REPO_BASE="file://$remote" bash "$here/push-package-manifest.sh" keylatch/homebrew-tap keylatch.rb "$out/keylatch.rb" "$tag"
push_dir() { PUSH_TOKEN=test PACKAGE_REPO_BASE="file://$remote" bash "$here/push-package-manifest.sh" keylatch/homebrew-tap Formula/keylatch.rb "$out/keylatch.rb" "$tag"; }
expect pass "push into a directory the tap does not have yet" push_dir
pushed_dir_ok() { cmp -s <(git -C "$remote/keylatch/homebrew-tap.git" show main:Formula/keylatch.rb) "$out/keylatch.rb"; }
expect pass "tap holds Formula/keylatch.rb" pushed_dir_ok

# coverage-threshold
cov="$work/cov"
mkdir -p "$cov"
m=github.com/keylatch/keylatch
cat >"$cov/profile.out" <<EOF
mode: atomic
$m/internal/sec/a.go:1.1,2.2 90 1
$m/internal/sec/a.go:3.1,4.2 10 0
$m/internal/sec/sub/b.go:1.1,2.2 80 1
$m/internal/sec/sub/b.go:3.1,4.2 20 0
$m/internal/other/c.go:1.1,2.2 70 1
$m/internal/other/c.go:3.1,4.2 30 0
$m/internal/other/c.go:3.1,4.2 30 2
$m/cmd/tool/main.go:1.1,2.2 10 0
EOF
floors() { printf '%s\n' "$@" >"$cov/floors.txt"; }
threshold() { bash "$here/coverage-threshold.sh" --floors "$cov/floors.txt" "$cov/profile.out"; }
floors "total 80" "default 80" "internal/sec/... 80" "cmd/tool exempt main package"
expect pass "floors met, duplicate blocks merged" threshold
floors "total 80" "default 80" "internal/sec/... 85" "cmd/tool exempt main package"
expect fail "subpackage below pattern floor" threshold
floors "total 80" "default 80" "internal/sec/... 85" "internal/sec/sub 80" "cmd/tool exempt main package"
expect pass "exact floor overrides pattern" threshold
floors "total 80" "default 80"
expect fail "unexempt package at zero" threshold
floors "total 90" "default 0"
expect fail "total below floor" threshold
floors "total 80" "default 80" "cmd/tool exempt"
expect fail "exemption without reason" threshold
floors "total 80" "default 80" "cmd/tool exempt main package" "internal/gone 80"
expect fail "stale floor entry" threshold
floors "default 80" "cmd/tool exempt main package"
expect fail "missing total floor" threshold
floors "total 80" "default 80" "internal/sec 120" "cmd/tool exempt main package"
expect fail "floor out of range" threshold
expect fail "missing profile" bash "$here/coverage-threshold.sh" --floors "$cov/floors.txt" "$cov/absent.out"
expect pass "checked-in floors file parses" bash -c "bash '$here/coverage-threshold.sh' --floors '$here/coverage-floors.txt' '$cov/profile.out' 2>&1 | grep -q 'matches no package'"

# image-tag-order: no user-facing tag or image signature before trivy passes
wfdir="$work/wf"
mkdir -p "$wfdir"
real_wf="$here/../.github/workflows/release.yml"
real_gr="$here/../.goreleaser.yml"
order() { bash "$here/image-tag-order.sh" "$1" "${2:-$real_gr}"; }
variant() { yq "$2" "$real_wf" >"$wfdir/$1.yml"; }
expect pass "release workflow scans before tagging and signing" order "$real_wf"
variant tag-first '.jobs.container-supply-chain.steps |= ([.[] | select(.name | test("user-facing tags"))] + [.[] | select(.name | test("user-facing tags") | not)])'
expect fail "user-facing tags created before trivy" order "$wfdir/tag-first.yml"
variant sign-first '.jobs.container-supply-chain.steps |= ([.[] | select(.name | test("sign container"))] + [.[] | select(.name | test("sign container") | not)])'
expect fail "image signed before trivy" order "$wfdir/sign-first.yml"
retag='{"runs-on": "ubuntu-latest", "steps": [{"run": "docker buildx imagetools create --tag ghcr.io/keylatch/keylatch:latest ghcr.io/keylatch/keylatch@sha256:0000000000000000000000000000000000000000000000000000000000000000"}]}'
variant retag-job ".jobs.retag = $retag | .jobs.retag.needs = [\"build-cli\"]"
expect fail "tag job that does not need the scan job" order "$wfdir/retag-job.yml"
variant retag-after ".jobs.retag = $retag | .jobs.retag.needs = [\"container-supply-chain\"]"
expect pass "tag job that needs the scan job" order "$wfdir/retag-after.yml"
variant tolerant-scan '(.jobs.container-supply-chain.steps[] | select(.name | test("trivy scan")) | ."continue-on-error") = true'
expect fail "trivy scan that cannot fail the job" order "$wfdir/tolerant-scan.yml"
variant no-exit-code '(.jobs.container-supply-chain.steps[] | select(.name | test("trivy scan")) | .run) |= sub("--exit-code 1", "--exit-code 0")'
expect fail "trivy scan without exit code 1" order "$wfdir/no-exit-code.yml"
variant no-scan 'del(.jobs.container-supply-chain.steps[] | select(.name | test("trivy scan")))'
expect fail "no trivy scan at all" order "$wfdir/no-scan.yml"
{
  cat "$real_gr"
  printf '%s\n' 'docker_manifests:' '  - name_template: ghcr.io/keylatch/keylatch:{{ .Version }}' '    image_templates:' '      - ghcr.io/keylatch/keylatch:{{ .Version }}-amd64'
} >"$wfdir/manifests.goreleaser.yml"
expect fail "goreleaser publishes a manifest" order "$real_wf" "$wfdir/manifests.goreleaser.yml"
sed 's/{{ .Version }}-amd64$/{{ .Version }}/' "$real_gr" >"$wfdir/unsuffixed.goreleaser.yml"
expect fail "goreleaser pushes an unsuffixed tag" order "$real_wf" "$wfdir/unsuffixed.goreleaser.yml"
variant one-arch 'del(.jobs.container-supply-chain.steps[] | select(.name | test("linux/arm64")))'
expect fail "no trivy scan for one staging architecture" order "$wfdir/one-arch.yml"
variant exit-word '(.jobs.container-supply-chain.steps[] | select(.name | test("trivy scan")) | .run) |= sub("--exit-code 1", "--exit-code 10")'
expect fail "exit code 1 must be a whole word" order "$wfdir/exit-word.yml"
variant exit-comment '(.jobs.container-supply-chain.steps[] | select(.name | test("trivy scan")) | .run) |= sub("--exit-code 1", "--exit-code 0 # was --exit-code 1")'
expect fail "exit code 1 only in a comment" order "$wfdir/exit-comment.yml"
variant low-severity '(.jobs.container-supply-chain.steps[] | select(.name | test("trivy scan")) | .run) |= sub("CRITICAL,HIGH", "CRITICAL")'
expect fail "trivy severity without HIGH" order "$wfdir/low-severity.yml"
variant scan-if '(.jobs.container-supply-chain.steps[] | select(.name | test("trivy scan")) | .if) = "false"'
expect fail "trivy scan with an if" order "$wfdir/scan-if.yml"
variant tag-if '(.jobs.container-supply-chain.steps[] | select(.name | test("user-facing tags")) | .if) = "always()"'
expect fail "tag step with an if" order "$wfdir/tag-if.yml"
variant tag-coe '(.jobs.container-supply-chain.steps[] | select(.name | test("user-facing tags")) | ."continue-on-error") = true'
expect fail "tag step with continue-on-error" order "$wfdir/tag-coe.yml"
variant scan-by-tag '(.jobs.container-supply-chain.steps[] | select(.name | test("trivy scan")) | .run) |= sub("keylatch@[^\"]*\"", "keylatch:latest\"")'
expect fail "trivy scans a moving tag" order "$wfdir/scan-by-tag.yml"
variant tag-from-tags '(.jobs.container-supply-chain.steps[] | select(.name | test("user-facing tags")) | .run) |= sub("keylatch@", "keylatch:")'
expect fail "user-facing tags built from tags" order "$wfdir/tag-from-tags.yml"
for tool in crane-copy crane-tag skopeo-copy oras-tag; do
  variant "tool-$tool" ".jobs.retag = $retag | .jobs.retag.needs = [\"build-cli\"] | .jobs.retag.steps[0].run = \"${tool%-*} ${tool#*-} a b\""
  expect fail "${tool%-*} ${tool#*-} before the scan" order "$wfdir/tool-$tool.yml"
done
variant publish-no-scan '.jobs.publish.needs -= ["container-supply-chain"]'
expect fail "publish does not need the scan job" order "$wfdir/publish-no-scan.yml"

# presence-marker-scan: no release binary built with a test tag. Both commands
# of every release platform are scanned.
. "$here/lib.sh"
pdist="$work/presence-dist"
presence_dist() {
  rm -rf "$pdist"
  local platform cmd ext
  for platform in "${RELEASE_PLATFORMS[@]}"; do
    ext=""
    [[ "$platform" == windows_* ]] && ext=".exe"
    for cmd in keylatch keylatchd; do
      mkdir -p "$pdist/${cmd}_${platform}_v1"
      printf 'release binary\0' >"$pdist/${cmd}_${platform}_v1/$cmd$ext"
    done
  done
}
presence() { bash "$here/presence-marker-scan.sh" "$pdist"; }
presence_dist
expect pass "release binaries without markers" presence
printf '\0C:\\ProgramData\\keylatch-ci-presence\0' >>"$pdist/keylatchd_windows_amd64_v1/keylatchd.exe"
expect fail "windows daemon with the answer directory" presence
presence_dist
printf '\0 (test presence build)\0' >>"$pdist/keylatchd_darwin_arm64_v1/keylatchd"
expect fail "darwin daemon with the presence note" presence
presence_dist
printf '\0test presence build\0' >>"$pdist/keylatchd_darwin_arm64_v1/keylatchd"
expect pass "doctor's phrase without the note" presence
for platform in "${RELEASE_PLATFORMS[@]}"; do
  ext=""
  [[ "$platform" == windows_* ]] && ext=".exe"
  presence_dist
  printf '\0keylatch-ci-upstream\0' >>"$pdist/keylatchd_${platform}_v1/keylatchd$ext"
  expect fail "$platform daemon with the test upstream file name" presence
  presence_dist
  printf '\0keylatch-ci-upstream\0' >>"$pdist/keylatch_${platform}_v1/keylatch$ext"
  expect fail "$platform command line carrying only the test upstream file name" presence
done
presence_dist
rm "$pdist/keylatch_windows_amd64_v1/keylatch.exe"
expect fail "a windows binary is missing" presence
presence_dist
rm "$pdist/keylatch_linux_arm64_v1/keylatch"
expect fail "a linux command line is missing" presence
expect fail "no dist directory" bash "$here/presence-marker-scan.sh" "$work/no-such-dist"

# check-sbom-licences against small CycloneDX SBOMs, using the real lists
lic="$here/../scripts/ci/check-sbom-licences.sh"
sbom() { # sbom FILE COMPONENT_JSON...
  local f="$1"
  shift
  jq -n '{bomFormat: "CycloneDX", specVersion: "1.6", components: $ARGS.positional}' --jsonargs "$@" >"$f"
}
comp() { # comp PURL LICENCE [PATH]; an empty licence records none, "expr:..." an expression
  local licences='[]'
  case "$2" in
    "") ;;
    expr:*) licences="$(jq -n --arg e "${2#expr:}" '[{expression: $e}]')" ;;
    *) licences="$(jq -n --arg id "$2" '[{license: {id: $id}}]')" ;;
  esac
  jq -n --arg purl "$1" --argjson l "$licences" --arg path "${3:-/go.mod}" \
    '{type: "library", name: ($purl | split("/") | last), purl: $purl, licenses: $l,
      properties: [{name: "syft:location:0:path", value: $path}]}'
}
mit="$(comp pkg:golang/example.com/mit@v1.0.0 MIT)"
sbom "$work/clean.cdx.json" "$mit" "$(comp pkg:golang/example.com/apache@v1.0.0 Apache-2.0)" \
  "$(comp pkg:golang/example.com/dual@v1.0.0 'expr:MIT OR GPL-2.0-only')"
expect pass "licences: every package is allowed" bash "$lic" "$work/clean.cdx.json"
sbom "$work/gpl.cdx.json" "$mit" "$(comp pkg:golang/example.com/copyleft@v1.0.0 GPL-3.0-only)"
expect fail "licences: a GPL package in what ships" bash "$lic" "$work/gpl.cdx.json"
sbom "$work/and.cdx.json" "$(comp pkg:golang/example.com/both@v1.0.0 'expr:MIT AND GPL-2.0-only')"
expect fail "licences: an AND expression with a GPL side" bash "$lic" "$work/and.cdx.json"
sbom "$work/unknown.cdx.json" "$mit" "$(comp pkg:golang/example.com/nolicence@v1.0.0 '')"
expect fail "licences: a package with no licence recorded" bash "$lic" "$work/unknown.cdx.json"
sbom "$work/opaque.cdx.json" "$(comp pkg:golang/example.com/opaque@v1.0.0 sha256:0123abcd)"
expect fail "licences: licence text that was not identified" bash "$lic" "$work/opaque.cdx.json"
sbom "$work/testonly.cdx.json" "$mit" "$(comp pkg:npm/copyleft-tool@1.0.0 GPL-3.0-only /tests/e2e/bun.lock)"
expect pass "licences: a GPL package under an excluded test path" bash "$lic" "$work/testonly.cdx.json"
sbom "$work/bw.cdx.json" "$mit" "$(comp 'pkg:npm/%40bitwarden/cli@2026.1.0' GPL-3.0-only /licenses/bitwarden-cli/package.json)"
expect pass "licences: bw in the image is the reviewed exception" bash "$lic" --scope image "$work/bw.cdx.json"
expect fail "licences: the bw exception does not apply to the source scan" bash "$lic" "$work/bw.cdx.json"
sbom "$work/deb.cdx.json" "$mit" "$(comp pkg:deb/debian/libc6@2.36 'expr:LGPL-2.1-or-later AND GPL-2.0-or-later' /var/lib/dpkg/status.d/libc6)"
expect pass "licences: the base image's Debian packages in the image scan" bash "$lic" --scope image "$work/deb.cdx.json"
expect fail "licences: Debian packages are not excepted in the source scan" bash "$lic" "$work/deb.cdx.json"
sbom "$work/gonolic.cdx.json" "$mit" "$(comp pkg:golang/example.com/inbinary@v1.0.0 '' /keylatch)"
expect fail "licences: a Go module with no licence in the image scan" bash "$lic" --scope image "$work/gonolic.cdx.json"
expect pass "licences: Go modules skipped in the image scan" bash "$lic" --scope image --skip-purl pkg:golang/ "$work/gonolic.cdx.json"
printf 'MIT\r\nApache-2.0\r\n' >"$work/crlf-allow.txt"
expect pass "licences: a list file with CRLF line endings" bash "$lic" --allowlist "$work/crlf-allow.txt" "$work/clean.cdx.json"
expect fail "licences: no SBOM" bash "$lic" "$work/no-such.cdx.json"

# desktop-linux-packages against stub package tools
if command -v yq >/dev/null; then
  pk="$work/pkg"
  mkdir -p "$pk/bin"
  cat >"$pk/goreleaser.yml" <<'YAML'
nfpms:
  - id: keylatch-linux
    contents:
      - src: a
        dst: /usr/lib/systemd/system/keylatchd.service
      - src: b
        dst: /usr/lib/sysusers.d/keylatch.conf
YAML
  cat >"$pk/bin/dpkg-deb" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  -c) cat "$PK/deb.list" ;;
  -f) sed -n "s/^$3: //p" "$PK/deb.control" ;;
  -I) cat "$PK/script.txt" ;;
esac
STUB
  cat >"$pk/bin/rpm" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *--qf*) cat "$PK/rpm.list" ;;
  *--provides*) cat "$PK/rpm.provides" ;;
  *--conflicts*) cat "$PK/rpm.conflicts" ;;
  *--obsoletes*) cat "$PK/rpm.obsoletes" ;;
  *--scripts*) cat "$PK/script.txt" ;;
esac
STUB
  chmod +x "$pk/bin"/*
  pk_reset() {
    printf -- '-rw-r--r-- root/root 10 2026-01-01 00:00 ./usr/lib/systemd/system/keylatchd.service\n-rw-r--r-- root/root 10 2026-01-01 00:00 ./usr/lib/sysusers.d/keylatch.conf\n-rwxr-xr-x root/root 10 2026-01-01 00:00 ./usr/bin/keylatch\n-rwxr-xr-x root/root 10 2026-01-01 00:00 ./usr/bin/keylatchd\n' >"$pk/deb.list"
    printf -- '-rw-r--r-- /usr/lib/systemd/system/keylatchd.service\n-rw-r--r-- /usr/lib/sysusers.d/keylatch.conf\n-rwxr-xr-x /usr/bin/keylatch\n-rwxr-xr-x /usr/bin/keylatchd\n' >"$pk/rpm.list"
    printf 'Package: keylatch-desktop\nProvides: keylatch\nConflicts: keylatch\nReplaces: keylatch\n' >"$pk/deb.control"
    printf 'keylatch = 1.0.0\n' >"$pk/rpm.provides"
    printf 'keylatch\n' >"$pk/rpm.conflicts"
    printf 'keylatch\n' >"$pk/rpm.obsoletes"
    printf 'systemd-sysusers keylatch.conf\nsystemctl daemon-reload\n' >"$pk/script.txt"
  }
  pkgs() { env PATH="$pk/bin:$PATH" PK="$pk" bash "$here/desktop-linux-packages.sh" x.deb x.rpm "$pk/goreleaser.yml"; }
  pk_reset
  expect pass "desktop packages carry the broker files and relations" pkgs
  pk_reset
  sed -i '/sysusers.d/d' "$pk/deb.list"
  expect fail "desktop deb lacks a broker file" pkgs
  pk_reset
  sed -i 's#^-rw-r--r-- /usr/lib/systemd#-rwxr-xr-x /usr/lib/systemd#' "$pk/rpm.list"
  expect fail "desktop rpm has another file mode" pkgs
  pk_reset
  sed -i '/keylatchd$/d' "$pk/rpm.list"
  expect fail "desktop rpm lacks keylatchd" pkgs
  pk_reset
  sed -i '/^Replaces/d' "$pk/deb.control"
  expect fail "desktop deb does not replace keylatch" pkgs
  pk_reset
  : >"$pk/rpm.obsoletes"
  expect fail "desktop rpm does not obsolete keylatch" pkgs
  pk_reset
  printf 'keylatch-extra\n' >"$pk/rpm.conflicts"
  expect fail "desktop rpm conflicts with another name" pkgs
  pk_reset
  printf 'nothing\n' >"$pk/script.txt"
  expect fail "desktop install scripts lack the sysusers step" pkgs
fi

# The Apple team ID is stamped into a macOS build (the CLI, or the desktop app's
# sidecar) only when that build is signed, and either the macOS switch is on or
# the run is the signing dry run (stamp-team-when-signed): a stamp on an
# unsigned build makes every broker install refuse. The stamping step must come
# after the apple signing step and take its sign output.
team_stamp_follows_signing() { # team_stamp_follows_signing WORKFLOW
  awk '
    function close_step() { if (stamping && !(seen_apple && gated)) bad = 1; stamping = 0; gated = 0 }
    /^      - / { close_step() }
    /id: apple$/ { seen_apple = 1 }
    /build-desktop-sidecar\.sh universal-apple-darwin|onboardsys\.SigningTeamID/ { stamping = 1 }
    /APPLE_TEAM_ID: \$\{\{ steps\.apple\.outputs\.sign == .true. && \(vars\.RELEASE_MACOS_SIGNED == .true. \|\| inputs\.stamp-team-when-signed\) && vars\.APPLE_TEAM_ID \|\| .. \}\}/ { gated = 1 }
    /APPLE_TEAM_ID: \$\{\{ inputs\.signing-environment/ { bad = 1 }
    END { close_step(); exit bad }
  ' "$1"
}
expect pass "desktop sidecar stamps the team only when the app is signed" team_stamp_follows_signing "$here/../.github/workflows/desktop-installers.yml"
expect pass "macOS CLI stamps the team only when it is signed" team_stamp_follows_signing "$here/../.github/workflows/darwin-cli.yml"
# The publish job copies the release files by name; a file the completeness
# check requires and the copy leaves out fails the release at its last step.
collects_testendpoint() {
  grep -qF -- '-name "keylatch-testendpoint_*.tar.gz"' "$here/../.github/workflows/release.yml"
}
expect pass "the release collects the conformance test archive" collects_testendpoint
# The release never forces the stamp; the dry run does, on both macOS builds.
stamp_override_only_in_dry_run() {
  ! grep -q 'stamp-team-when-signed' "$here/../.github/workflows/release.yml" &&
    [[ "$(grep -c 'stamp-team-when-signed: true' "$here/../.github/workflows/release-signing-dry-run.yml")" == 2 ]]
}
expect pass "only the signing dry run forces the team stamp" stamp_override_only_in_dry_run
# The dry run checks the bundled keylatch against the requirement the broker
# install builds; each fragment of that requirement in internal/onboardsys
# must appear in the workflow's check, so the two cannot drift apart.
broker_requirement_matches() {
  local go="$here/../internal/onboardsys/broker.go" wf="$here/../.github/workflows/desktop-installers.yml" frag
  [[ -f "$go" ]] || return 0
  for frag in 'anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists' \
    'certificate leaf[field.1.2.840.113635.100.6.1.13] exists' \
    'certificate leaf[subject.OU] = ' \
    'identifier "dev.keylatch.keylatch" or identifier "dev.keylatch.keylatchd"'; do
    grep -qF -- "$frag" "$go" || return 1
    grep -qF -- "$frag" "$wf" || return 1
  done
  grep -q 'codesign --verify --strict -R="\$req" "\$app/Contents/MacOS/keylatch"' "$wf"
}
expect pass "the dry run checks the bundled keylatch against the broker install's requirement" broker_requirement_matches
cat >"$work/early-stamp.yml" <<'EOF'
    steps:
      - name: build the universal sidecar
        env:
          APPLE_TEAM_ID: ${{ inputs.signing-environment != '' && vars.APPLE_TEAM_ID || '' }}
        run: bash scripts/build-desktop-sidecar.sh universal-apple-darwin "1.2.3"
      - name: apple signing setup
        id: apple
EOF
expect fail "a sidecar stamped before the signing decision" team_stamp_follows_signing "$work/early-stamp.yml"
cat >"$work/no-switch.yml" <<'EOF'
    steps:
      - name: apple signing setup
        id: apple
      - name: build the universal sidecar
        env:
          APPLE_TEAM_ID: ${{ steps.apple.outputs.sign == 'true' && vars.APPLE_TEAM_ID || '' }}
        run: bash scripts/build-desktop-sidecar.sh universal-apple-darwin "1.2.3"
EOF
expect fail "a stamp that ignores the macOS switch" team_stamp_follows_signing "$work/no-switch.yml"
sidecar_needs_signed() { grep -qF -- '"${SIDECAR_SIGNED:-}" == true && -n "${APPLE_TEAM_ID:-}"' "$here/../scripts/build-desktop-sidecar.sh"; }
expect pass "the sidecar script stamps only when told the build is signed" sidecar_needs_signed

# The keylatch deb and rpm never install beside keylatch-desktop, which bundles
# the same CLI and broker files: both formats conflict with it, the deb also
# replaces it, and nothing makes the rpm obsolete it (nfpm writes a
# package-level replaces as rpm Obsoletes).
cli_package_excludes_desktop() { # cli_package_excludes_desktop GORELEASER_YML
  awk '
    /^  - id: keylatch-linux$/ { inblock = 1; next }
    inblock && (/^  - id: / || /^[a-z]/) { inblock = 0 }
    !inblock { next }
    /^    conflicts:$/ { section = "conflicts"; next }
    /^    overrides:$/ { section = "overrides"; next }
    /^    replaces:$/ { pkg_replaces = 1 }
    /^      deb:$/ && section == "overrides" { section = "deb"; next }
    /^        replaces:$/ && section == "deb" { section = "deb-replaces"; next }
    /^    [a-z_]+:/ { section = "" }
    section == "conflicts" && /^      - keylatch-desktop$/ { conflicts = 1 }
    section == "deb-replaces" && /^          - keylatch-desktop$/ { deb_replaces = 1 }
    END { exit !(conflicts && deb_replaces && !pkg_replaces) }
  ' "$1"
}
expect pass "the CLI packages conflict with keylatch-desktop, and the deb replaces it" cli_package_excludes_desktop "$here/../.goreleaser.yml"
cat >"$work/obsoletes.yml" <<'EOF'
nfpms:
  - id: keylatch-linux
    package_name: keylatch
    conflicts:
      - keylatch-desktop
    replaces:
      - keylatch-desktop
    overrides:
      deb:
        replaces:
          - keylatch-desktop
EOF
expect fail "a package-level replaces would make the rpm obsolete keylatch-desktop" cli_package_excludes_desktop "$work/obsoletes.yml"
sed '/^    replaces:$/,/^      - keylatch-desktop$/d' "$work/obsoletes.yml" >"$work/no-obsoletes.yml"
expect pass "the same block without the package-level replaces passes" cli_package_excludes_desktop "$work/no-obsoletes.yml"

# front-door manifest
expect pass "the front-door manifest tests pass" bash "$here/../scripts/ci/front-door-manifest.test.sh"
# check-surface
surface_real="$here/surface.json"
surface() { bash "$here/check-surface.sh" --surface "$1"; }
mutate() { jq "$1" "$surface_real" >"$work/surface-$2.json"; }
expect pass "the committed release surface is fully proven" bash "$here/check-surface.sh"
mutate '(.commands[] | select(.hidden | not)) |= (if .path == "keylatch run" then .test = "" else . end)' command
expect fail "a visible command with no proving test" surface "$work/surface-command.json"
mutate '(.commands[] | select(.path == "keylatch run") | .flags[0].test) = ""' flag
expect fail "a flag with no proving test" surface "$work/surface-flag.json"
mutate '(.manifest[] | select(.id == "keychain") | .test) = ""' row
expect fail "a Supported manifest row with no proving test" surface "$work/surface-row.json"
mutate '(.manifest[] | select(.id == "file") | .test) = ""' preview
expect pass "a Preview manifest row needs no proving test" surface "$work/surface-preview.json"
mutate '(.pages[0].test) = ""' page
expect fail "a web page with no proving test" surface "$work/surface-page.json"
mutate '(.installers[0].test) = ""' installer
expect fail "an installer with no proving test" surface "$work/surface-installer.json"
mutate '.commands += [{path: "keylatch dump-secrets", hidden: true, test: "", flags: []}]' hidden
expect fail "a hidden command that is not allowed plumbing" surface "$work/surface-hidden.json"
mutate '.commands += [{path: "keylatch git-credential", hidden: true, test: "", flags: []}]' plumbing
expect pass "a hidden plumbing command is allowed" surface "$work/surface-plumbing.json"
mutate '(.commands[] | select(.path == "keylatch run") | .test) = "internal/cli:TestNothing" | (.commands[] | select(.path == "keylatch run") | .flags[].test) = "missing-dir/x_test.go"' missing
expect fail "a proof that names a missing file" surface "$work/surface-missing.json"

printf '{' >"$work/surface-malformed.json"
expect fail "a malformed surface file" surface "$work/surface-malformed.json"
printf '{}' >"$work/surface-empty.json"
expect fail "a surface file with nothing in it" surface "$work/surface-empty.json"
mutate '.commands = []' nocommands
expect fail "a surface file with no commands" surface "$work/surface-nocommands.json"

surface_root="$work/surface-root"
mkdir -p "$surface_root"
for entry in "$here"/../*; do
  [[ "$(basename "$entry")" == docs ]] || ln -s "$entry" "$surface_root/$(basename "$entry")"
done
mkdir -p "$surface_root/docs"
surface_docs() { bash "$here/check-surface.sh" --root "$surface_root" --surface "$surface_real"; }
printf 'Use the `keylatch` command.\n' >"$surface_root/docs/clean.md"
expect pass "a document that names nothing removed" surface_docs
printf 'Set the backend to `gcp-sm`.\n' >"$surface_root/docs/stale.md"
expect fail "a document that offers a removed backend" surface_docs
printf 'Use doppler for the secrets.\n' >"$surface_root/docs/stale.md"
expect fail "a document that names a removed backend without quotes" surface_docs
printf '`gcp-sm` is not in this release.\n' >"$surface_root/docs/stale.md"
expect pass "a document that says the backend is not in this release" surface_docs
printf 'The receipts file is set by KEYLATCH_RECEIPTS_PATH.\n' >"$surface_root/docs/stale.md"
expect fail "a document that names the removed receipts path" surface_docs

# first release after a version reset: v0.1.0 and v0.1.0-rc.N pass whether or
# not a higher v0.9.10 tag exists in the history, and nothing compares a new tag
# with the existing ones
reset_repo() {
  local dir="$1" old="$2"
  git init -q -b main "$dir"
  git -C "$dir" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m base
  if [[ "$old" == with-old ]]; then
    git -C "$dir" -c user.name=t -c user.email=t@example.com tag -a v0.9.10 -m old
  fi
  git -C "$dir" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m reset
  git -C "$dir" -c user.name=t -c user.email=t@example.com tag -a v0.1.0 -m first
  git -C "$dir" -c user.name=t -c user.email=t@example.com tag -a v0.1.0-rc.1 -m candidate
}
for history in with-old no-old; do
  reset_dir="$work/reset-$history"
  reset_repo "$reset_dir" "$history"
  reset_on_main() { (cd "$reset_dir" && bash "$here/tag-on-main.sh" "$@"); }
  expect pass "v0.1.0 on main ($history)" reset_on_main v0.1.0 main
  expect pass "v0.1.0-rc.1 on main ($history)" reset_on_main v0.1.0-rc.1 main
  expect fail "malformed v0.1 ($history)" reset_on_main v0.1 main
  expect fail "tag without v ($history)" reset_on_main 0.1.0 main
  expect fail "unknown prerelease label ($history)" reset_on_main v0.1.0-preview.1 main
  expect fail "prerelease without a number ($history)" reset_on_main v0.1.0-rc main
  expect fail "build metadata ($history)" reset_on_main v0.1.0+build main
done
expect pass "old v0.9.10 tag is still a valid tag" bash -c ". '$here/lib.sh'; require_tag v0.9.10"
reset_identity() { printf '%s' "https://github.com/keylatch/keylatch/.github/workflows/release.yml@refs/tags/$1" | grep -qE "$(bash -c ". '$here/lib.sh'; printf %s \"\$COSIGN_IDENTITY_REGEXP\"")"; }
expect pass "cosign identity accepts v0.1.0" reset_identity v0.1.0
expect pass "cosign identity accepts v0.1.0-rc.1" reset_identity v0.1.0-rc.1
expect fail "cosign identity rejects a branch ref" reset_identity ../heads/main
any_identity() { printf '%s' "$1" | grep -qE "$(bash -c ". '$here/lib.sh'; printf %s \"\$COSIGN_IDENTITY_REGEXP\"")"; }
expect fail "cosign identity rejects the main-branch attest workflow" any_identity "https://github.com/keylatch/keylatch/.github/workflows/attest-release.yml@refs/heads/main"
expect fail "cosign identity rejects the attest workflow at a tag" any_identity "https://github.com/keylatch/keylatch/.github/workflows/attest-release.yml@refs/tags/v0.1.0"
expect fail "cosign identity rejects release.yml on main" any_identity "https://github.com/keylatch/keylatch/.github/workflows/release.yml@refs/heads/main"
# Every copy of the identity in the installer, the setup action and the docs equals lib.sh.
identity_copies() {
  local want f
  want=$(bash -c ". '$here/lib.sh'; printf %s \"\$COSIGN_IDENTITY_REGEXP\"")
  for f in installers/install.sh actions/setup/action.yml README.md SECURITY.md docs/verifying-releases.md; do
    grep -qF -- "'$want'" "$here/../$f" || { echo "$f does not carry the identity from lib.sh"; return 1; }
  done
  ! grep -rq --exclude='*.test.sh' "attest-release" "$here/../installers" "$here/../actions" "$here/../README.md" "$here/../SECURITY.md" "$here/../docs" "$here/../.github/workflows"
}
expect pass "every copy of the cosign identity equals lib.sh" identity_copies

reset_rel="$work/reset-release"
make_reset_release() {
  local v="$1" p ext f
  rm -rf "$reset_rel" && mkdir -p "$reset_rel"
  for p in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64 windows_amd64 windows_arm64; do
    ext=tar.gz
    [[ $p == windows_* ]] && ext=zip
    echo "$p" >"$reset_rel/keylatch_${v}_${p}.${ext}"
  done
  echo testendpoint >"$reset_rel/keylatch-testendpoint_${v}_linux_amd64.tar.gz"
  (cd "$reset_rel" && sha256sum "keylatch_${v}_"* "keylatch-testendpoint_${v}_"* >"keylatch-${v}_checksums.txt")
  for f in "keylatch-v${v}.cdx.json" "keylatch-v${v}.spdx.json" "keylatch-v${v}-provenance.intoto.jsonl"; do
    echo '{}' >"$reset_rel/$f"
  done
  for f in "$reset_rel/keylatch_${v}_"* "$reset_rel/keylatch-testendpoint_${v}_"* "$reset_rel/keylatch-${v}_checksums.txt" "$reset_rel"/*.cdx.json "$reset_rel"/*.spdx.json; do
    touch "$f.sig" "$f.pem"
  done
}
for v in 0.1.0 0.1.0-rc.1; do
  make_reset_release "$v"
  expect pass "complete v$v release" bash "$here/verify-release-assets.sh" --presence-only "$reset_rel" "v$v"
  expect fail "v$v assets under the v0.9.10 name" bash "$here/verify-release-assets.sh" --presence-only "$reset_rel" v0.9.10
done

# set-version stamps a v0.1.0 tag into every manifest and --check sees the placeholder
reset_root="$work/reset-root"
mkdir -p "$reset_root/src-tauri" "$reset_root/web"
cp "$here/../src-tauri/tauri.conf.json" "$here/../src-tauri/Cargo.toml" "$here/../src-tauri/Cargo.lock" "$reset_root/src-tauri/"
cp "$here/../web/package.json" "$reset_root/web/"
expect pass "manifests hold the placeholder" bash "$here/../scripts/set-version.sh" --check "$reset_root"
for v in v0.1.0 v0.1.0-rc.1; do
  expect pass "set-version stamps $v" bash "$here/../scripts/set-version.sh" "$v" "$reset_root"
  expect pass "tauri.conf.json holds ${v#v}" test "$(jq -r .version "$reset_root/src-tauri/tauri.conf.json")" = "${v#v}"
  expect pass "web/package.json holds ${v#v}" test "$(jq -r .version "$reset_root/web/package.json")" = "${v#v}"
  expect pass "Cargo.toml holds ${v#v}" grep -qx "version = \"${v#v}\"" "$reset_root/src-tauri/Cargo.toml"
done
expect fail "set-version rejects a malformed tag" bash "$here/../scripts/set-version.sh" v0.1 "$reset_root"

# audit gate
aud="$work/aud"
mkdir -p "$aud"
audit_report() {
  local f="$aud/$1.md"
  shift
  {
    echo '# Audit'
    echo
    echo '| ID | Severity | Area | Title | Status | Resolution |'
    echo '|----|----------|------|-------|--------|------------|'
    printf '%s\n' "$@"
  } >"$f"
}
audit_report ok '| first | high | ci | Injection | fixed | Moved to env |' '| second | medium | cli | Argv | accepted | see known-limitations.md |' '| third | low | docs | Typo | routed | |' '| fourth | info | ci | Note | open | |'
audit_report open-high '| first | high | ci | Injection | open | |'
audit_report accepted-high '| first | high | ci | Injection | accepted | known-limitations.md |'
audit_report critical-routed '| first | critical | ci | Injection | routed | later |'
audit_report accepted-no-ref '| first | medium | ci | Thing | accepted | we live with it |'
audit_report fixed-empty '| first | low | ci | Thing | fixed | |'
audit_report bad-severity '| first | severe | ci | Thing | fixed | done |'
audit_report bad-status '| first | low | ci | Thing | wontfix | done |'
printf '# Audit\n\nNo table here.\n' >"$aud/no-table.md"
expect pass "audit report that satisfies the gate" bash "$here/check-audit.sh" "$aud/ok.md"
expect fail "open high finding" bash "$here/check-audit.sh" "$aud/open-high.md"
expect fail "accepted high finding" bash "$here/check-audit.sh" "$aud/accepted-high.md"
expect fail "routed critical finding" bash "$here/check-audit.sh" "$aud/critical-routed.md"
expect fail "accepted medium without a known-limitations reference" bash "$here/check-audit.sh" "$aud/accepted-no-ref.md"
expect fail "fixed finding without a resolution" bash "$here/check-audit.sh" "$aud/fixed-empty.md"
expect fail "unknown severity" bash "$here/check-audit.sh" "$aud/bad-severity.md"
expect fail "unknown status" bash "$here/check-audit.sh" "$aud/bad-status.md"
expect fail "report without a findings table" bash "$here/check-audit.sh" "$aud/no-table.md"
expect fail "missing report" bash "$here/check-audit.sh" "$aud/absent.md"
expect pass "lint mode only warns about an open high finding" bash "$here/check-audit.sh" --lint "$aud/open-high.md"
expect fail "lint mode still rejects an unknown status" bash "$here/check-audit.sh" --lint "$aud/bad-status.md"
expect fail "lint mode still rejects an accepted finding without a reference" bash "$here/check-audit.sh" --lint "$aud/accepted-no-ref.md"
expect pass "the repository report has a valid findings table" bash "$here/check-audit.sh" --lint
if [[ ! -e "$here/audit/0.1.0-audit.md" ]]; then
  expect fail "absent default report is strict" bash "$here/check-audit.sh"
  expect pass "absent default report is skipped when optional" env RELEASE_AUDIT_OPTIONAL=1 bash "$here/check-audit.sh"
  expect fail "an explicit missing report is never skipped" env RELEASE_AUDIT_OPTIONAL=1 bash "$here/check-audit.sh" "$aud/absent.md"
fi

# workflow injection lint
inj="$work/inj"
mkdir -p "$inj"
printf '%s\n' 'jobs:' '  a:' '    steps:' '      - name: x' '        run: echo "${{ inputs.version }}"' >"$inj/inline.yml"
printf '%s\n' 'jobs:' '  a:' '    steps:' '      - name: x' '        run: |' '          set -e' '          echo "${{ github.event.pull_request.title }}"' >"$inj/block.yml"
printf '%s\n' 'jobs:' '  a:' '    steps:' '      - run: |' '          echo "${{ github.head_ref }}"' >"$inj/dash.yml"
printf '%s\n' 'jobs:' '  a:' '    steps:' '      - name: x' '        env:' '          V: ${{ inputs.version }}' '        run: |' '          echo "$V"' '      - name: y' '        if: ${{ inputs.x }}' '        with:' '          v: ${{ github.event.inputs.v }}' >"$inj/clean.yml"
expect fail "inline run expands an input" bash "$here/../scripts/ci/check-workflow-injection.sh" "$inj/inline.yml"
expect fail "block run expands an event field" bash "$here/../scripts/ci/check-workflow-injection.sh" "$inj/block.yml"
expect fail "list-item run expands the head ref" bash "$here/../scripts/ci/check-workflow-injection.sh" "$inj/dash.yml"
expect pass "env-passed inputs are accepted" bash "$here/../scripts/ci/check-workflow-injection.sh" "$inj/clean.yml"
expect pass "repository workflows are clean" bash "$here/../scripts/ci/check-workflow-injection.sh"
# e2e-devtools-unshipped
devtools="$work/devtools"
devtools_fixture() {
  rm -rf "$devtools"
  mkdir -p "$devtools/.github/workflows" "$devtools/src-tauri"
  printf 'run: cargo tauri build --debug --no-bundle --ci --features e2e-devtools\n' >"$devtools/.github/workflows/onboarding-e2e-desktop.yml"
  printf 'run: cargo tauri build --ci --bundles dmg\n' >"$devtools/.github/workflows/desktop-installers.yml"
  printf 'run: goreleaser release\n' >"$devtools/.github/workflows/release.yml"
  printf '[features]\ndefault = ["custom-protocol"]\ne2e-devtools = []\n' >"$devtools/src-tauri/Cargo.toml"
}
devtools_check() { bash "$here/e2e-devtools-unshipped.sh" "$devtools"; }
devtools_fixture
expect pass "the feature only in the desktop test" devtools_check
printf 'run: bash release-checks/e2e-devtools-unshipped.sh\n' >>"$devtools/.github/workflows/release.yml"
expect pass "a workflow that runs this check" devtools_check
devtools_fixture
printf 'run: cargo tauri build --ci --features e2e-devtools\n' >>"$devtools/.github/workflows/desktop-installers.yml"
expect fail "an installer build with the feature" devtools_check
devtools_fixture
printf 'run: cargo build --features "custom-protocol,e2e-devtools"\n' >"$devtools/.github/workflows/nightly.yml"
expect fail "another workflow naming the feature" devtools_check
devtools_fixture
printf 'run: cargo tauri build --ci -- --all-features\n' >>"$devtools/.github/workflows/release.yml"
expect fail "a release build with all features" devtools_check
devtools_fixture
printf '[features]\ndefault = ["custom-protocol", "e2e-devtools"]\ne2e-devtools = []\n' >"$devtools/src-tauri/Cargo.toml"
expect fail "the feature on by default" devtools_check
devtools_fixture
printf '[features]\ndefault = [\n  "custom-protocol",\n  "test-hooks",\n]\n' >"$devtools/src-tauri/Cargo.toml"
expect fail "a test feature in a multi-line default" devtools_check
devtools_fixture
printf '[features]\ndefault = ["custom-protocol", "e2e-other"]\n' >"$devtools/src-tauri/Cargo.toml"
expect fail "another e2e feature in the default list" devtools_check
devtools_fixture
printf 'plain app\n' >"$devtools/clean.bin"
printf 'x\0--remote-debugging-port=9222\0y' >"$devtools/port.bin"
expect pass "binary without the debugging port" bash "$here/e2e-devtools-unshipped.sh" "$devtools" --binary "$devtools/clean.bin"
expect fail "binary with the debugging port" bash "$here/e2e-devtools-unshipped.sh" "$devtools" --binary "$devtools/port.bin"
expect fail "a missing binary" bash "$here/e2e-devtools-unshipped.sh" "$devtools" --binary "$devtools/absent.bin"
expect pass "the repository is clean" bash "$here/e2e-devtools-unshipped.sh"
# e2e-build-tag-unshipped
etag="$work/etag"
etag_fixture() {
  rm -rf "$etag"
  mkdir -p "$etag/.github/workflows" "$etag/scripts"
  printf 'run: go build -tags keylatch_e2e ./cmd/keylatch\n' >"$etag/.github/workflows/ci.yml"
  printf 'run: go build ./cmd/keylatch\n' >"$etag/.github/workflows/onboarding-e2e.yml"
  printf 'run: goreleaser release\nrun: bash release-checks/e2e-build-tag-unshipped.sh\n' >"$etag/.github/workflows/release.yml"
  printf 'builds:\n  - tags: [osusergo]\n' >"$etag/.goreleaser.yml"
  printf 'go build -o keylatchd ./cmd/keylatchd\n' >"$etag/scripts/build-desktop-sidecar.sh"
}
etag_check() { bash "$here/e2e-build-tag-unshipped.sh" "$etag" "$@"; }
etag_fixture
expect pass "the tag only in the test workflow" etag_check
printf 'run: go build -tags keylatch_e2e ./cmd/keylatchd\n' >>"$etag/.github/workflows/release.yml"
expect fail "a release build with the tag" etag_check
etag_fixture
printf 'run: go build -tags "osusergo,keylatch_e2e" ./cmd/keylatch\n' >"$etag/.github/workflows/desktop-installers.yml"
expect fail "an installer build with the tag" etag_check
etag_fixture
printf 'builds:\n  - tags: [osusergo, keylatch_e2e]\n' >"$etag/.goreleaser.yml"
expect fail "goreleaser with the tag" etag_check
etag_fixture
printf 'go build -tags keylatch_e2e -o keylatchd ./cmd/keylatchd\n' >"$etag/scripts/build-desktop-sidecar.sh"
expect fail "the sidecar build with the tag" etag_check
etag_fixture
printf 'run: go build -tags=keylatch_e2e ./cmd/keylatch\n' >"$etag/.github/workflows/onboarding-e2e.yml"
expect fail "another test workflow with the tag" etag_check
etag_fixture
printf 'run: go build -tags keylatch_e2e_extra ./cmd/keylatch\n' >"$etag/.github/workflows/nightly.yml"
expect pass "a longer tag name is another tag" etag_check
etag_fixture
printf 'run: go build -tags dockersmoke ./cmd/keylatch\n' >"$etag/.github/workflows/onboarding-e2e-docker.yml"
expect pass "the Docker smoke tag only in its own workflow" etag_check
printf 'run: go build -tags dockersmoke ./cmd/keylatch\n' >>"$etag/.github/workflows/release.yml"
expect fail "a release build with the Docker smoke tag" etag_check
etag_fixture
printf 'run: go build -tags "x,dockersmoke" ./cmd/keylatch\n' >"$etag/.github/workflows/ci.yml"
expect fail "the other test workflow with the Docker smoke tag" etag_check
etag_fixture
printf 'builds:\n  - tags: [dockersmoke]\n' >"$etag/.goreleaser.yml"
expect fail "goreleaser with the Docker smoke tag" etag_check
etag_fixture
# Real Go binaries, so go version -m has build information to read.
mod="$work/etagmod"
mkdir -p "$mod"
printf 'module example.com/etag\n\ngo 1.21\n' >"$mod/go.mod"
printf 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("plain") }\n' >"$mod/main.go"
mkdir -p "$etag/clean/x_linux_amd64_v1" "$etag/tagged/x_linux_amd64_v1" "$etag/marked/x_linux_amd64_v1" "$etag/none" "$etag/notgo/x_linux_amd64_v1"
(cd "$mod" && GOFLAGS= go build -o "$etag/clean/x_linux_amd64_v1/keylatch" . && GOFLAGS= go build -tags keylatch_e2e -o "$etag/tagged/x_linux_amd64_v1/keylatchd" .)
printf 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("KEYLATCH_E2E_NO_OS_KEYRING") }\n' >"$mod/main.go"
(cd "$mod" && GOFLAGS= go build -o "$etag/marked/x_linux_amd64_v1/keylatch" .)
printf 'not a program\n' >"$etag/notgo/x_linux_amd64_v1/keylatch"
mkdir -p "$etag/smoketagged/x_linux_amd64_v1" "$etag/smokemarked/x_linux_amd64_v1"
printf 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("plain") }\n' >"$mod/main.go"
(cd "$mod" && GOFLAGS= go build -tags dockersmoke -o "$etag/smoketagged/x_linux_amd64_v1/keylatch" .)
printf 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("KEYLATCH_SMOKE_IMAGE") }\n' >"$mod/main.go"
(cd "$mod" && GOFLAGS= go build -o "$etag/smokemarked/x_linux_amd64_v1/keylatch" .)
expect fail "a binary built with the Docker smoke tag" etag_check --dist "$etag/smoketagged"
expect fail "a binary with the Docker smoke switch in it" etag_check --dist "$etag/smokemarked"
expect pass "binaries built without the tag" etag_check --dist "$etag/clean"
expect fail "a binary built with the tag" etag_check --dist "$etag/tagged"
expect fail "a binary with the switch name in it" etag_check --dist "$etag/marked"
expect fail "a directory with no binary" etag_check --dist "$etag/none"
expect fail "a binary go cannot read" etag_check --dist "$etag/notgo"
expect pass "the repository is clean of the tag" bash "$here/e2e-build-tag-unshipped.sh"
# testhooks-build-tag-unshipped
thook="$work/thook"
thook_fixture() {
  rm -rf "$thook"
  mkdir -p "$thook/.github/workflows" "$thook/.github/actions/go-test" "$thook/scripts"
  printf 'run: go test -short -tags keylatch_testhooks ./...\n' >"$thook/.github/actions/go-test/action.yml"
  printf 'run: go test -tags keylatch_testhooks ./...\n' >"$thook/.github/workflows/ci.yml"
  printf 'run: goreleaser release\n' >"$thook/.github/workflows/release.yml"
  printf 'run: go build ./cmd/keylatch\n' >"$thook/.github/workflows/desktop-installers.yml"
  printf 'builds:\n  - tags: [osusergo]\n' >"$thook/.goreleaser.yml"
  printf 'go build -o keylatchd ./cmd/keylatchd\n' >"$thook/scripts/build-desktop-sidecar.sh"
  printf '.PHONY: build test coverage\n\nbuild:\n\tgo build ./...\n\ntest:\n\tgo test -tags keylatch_testhooks ./...\n\ncoverage:\n\tgo test -tags keylatch_testhooks -coverprofile=c.out ./...\n\ntest-core:\n\tgo test -tags keylatch_testhooks ./internal/...\n' >"$thook/Makefile"
}
thook_check() { bash "$here/testhooks-build-tag-unshipped.sh" "$thook" "$@"; }
thook_fixture
expect pass "the testhooks tag only in test builds" thook_check
printf 'run: go build -tags keylatch_testhooks ./cmd/keylatchd\n' >>"$thook/.github/workflows/release.yml"
expect fail "a release build with the testhooks tag" thook_check
thook_fixture
printf 'run: go build -tags "osusergo,keylatch_testhooks" ./cmd/keylatch\n' >"$thook/.github/workflows/desktop-installers.yml"
expect fail "an installer build with the testhooks tag" thook_check
thook_fixture
printf 'builds:\n  - tags: [osusergo, keylatch_testhooks]\n' >"$thook/.goreleaser.yml"
expect fail "goreleaser with the testhooks tag" thook_check
thook_fixture
printf 'go build -tags keylatch_testhooks -o keylatchd ./cmd/keylatchd\n' >"$thook/scripts/build-desktop-sidecar.sh"
expect fail "the sidecar build with the testhooks tag" thook_check
thook_fixture
printf '\nrelease:\n\tgo build -tags keylatch_testhooks ./cmd/keylatch\n' >>"$thook/Makefile"
expect fail "a Makefile release target with the testhooks tag" thook_check
thook_fixture
sed -i 's|^\tgo build ./...$|\tgo build -tags keylatch_testhooks ./...|' "$thook/Makefile"
expect fail "the Makefile build target with the testhooks tag" thook_check
thook_fixture
printf 'GOFLAGS := -tags=keylatch_testhooks\n' | cat - "$thook/Makefile" >"$thook/Makefile.new" && mv "$thook/Makefile.new" "$thook/Makefile"
expect fail "a Makefile variable with the testhooks tag" thook_check
thook_fixture
printf 'run: go build -tags keylatch_testhooks_extra ./cmd/keylatch\n' >>"$thook/.github/workflows/release.yml"
expect pass "a longer name is another tag" thook_check
mkdir -p "$thook/dist/clean/x_linux_amd64_v1" "$thook/dist/tagged/x_linux_amd64_v1" "$thook/dist/none"
printf 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("plain") }\n' >"$mod/main.go"
(cd "$mod" && GOFLAGS= go build -o "$thook/dist/clean/x_linux_amd64_v1/keylatchd" . && GOFLAGS= go build -tags keylatch_testhooks -o "$thook/dist/tagged/x_linux_amd64_v1/keylatch" .)
expect pass "binaries built without the testhooks tag" thook_check --dist "$thook/dist/clean"
expect fail "a binary built with the testhooks tag" thook_check --dist "$thook/dist/tagged"
expect fail "a directory with no binary for the testhooks check" thook_check --dist "$thook/dist/none"
expect pass "the repository is clean of the testhooks tag" bash "$here/testhooks-build-tag-unshipped.sh"

echo "release checks: $passed passed, $failed failed"
((failed == 0))
