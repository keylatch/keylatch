#!/usr/bin/env bash
# Runs the onboarding end-to-end check (setup, a stored throwaway key, one
# keylatch run through the gateway against a stand-in command, agent
# classification) with the keylatch and keylatchd a package manager installed.
#
# Usage: tests/install-smoke/run.sh <dir with the installed keylatch and keylatchd>
#
# The product has no way to point a provider call at a local server (custom
# secrets and provider templates are HTTPS to public hosts), so, as in
# tests/onboarding/e2e.sh, the child of the run is a stand-in command and
# nothing leaves the machine. The installed binaries are copied under the home
# directory, because keylatch refuses to start its gateway from the system
# temporary directory, and next to the stand-in harness built from this checkout.
set -euo pipefail

src=${1:?usage: run.sh <dir with the installed keylatch and keylatchd>}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
os=$(uname -s)
ext=""
case "$os" in MINGW* | MSYS* | CYGWIN*) ext=".exe" ;; esac

bin="$HOME/keylatch-e2e/bin"
rm -rf "$HOME/keylatch-e2e"
mkdir -p "$bin/harness"
for f in keylatch keylatchd; do
  [[ -f $src/$f$ext ]] || { echo "FAIL: $src/$f$ext is not installed" >&2; exit 1; }
  cp "$src/$f$ext" "$bin/$f$ext"
done
# The fake harness is a test helper: it needs no VCS stamp, and the repository
# checkout belongs to another user inside the Fedora container.
(cd "$root" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$bin/harness/claude$ext" ./tests/onboarding/fakeharness)
"$bin/keylatch$ext" --version

case "$os" in
Linux)
  # A private session bus with an unlocked keyring, as after a desktop login.
  dbus-run-session -- bash -c 'echo "" | gnome-keyring-daemon --unlock --components=secrets >/dev/null; exec "$@"' _ \
    bash "$root/tests/onboarding/e2e.sh" "$bin" keychain
  ;;
Darwin)
  trap 'bash "$root/tests/onboarding/macos-keychain.sh" remove' EXIT
  bash "$root/tests/onboarding/macos-keychain.sh" create
  bash "$root/tests/onboarding/macos-keychain.sh" use
  bash "$root/tests/onboarding/e2e.sh" "$bin" keychain
  ;;
*)
  bash "$root/tests/onboarding/e2e.sh" "$bin" keychain
  ;;
esac
