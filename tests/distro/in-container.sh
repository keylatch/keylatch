#!/bin/sh
# Runs inside a Linux container whose init is not systemd (Alpine with OpenRC,
# Void with runit) and checks the in-user fallback: setup explains what in-user
# mode protects and completes, 'keylatch setup broker' refuses with the same
# explanation and changes nothing, and the package's postinstall script
# finishes and says why there is no broker.
#
# Usage: in-container.sh <keylatch binary> <postinstall script>
set -eu

kl=$1
postinstall=$2
work=$(mktemp -d)
failures=0

fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

expect() { # expect <file> <text>
  grep -qF -- "$2" "$1" || fail "$1 lacks: $2"
}

if [ -d /run/systemd/system ]; then
  echo "FAIL: systemd is running in this container, so the check proves nothing" >&2
  exit 1
fi

# A container has no keyring and no terminal for a passphrase: the operator's
# own config file allows a throwaway file key, as on the CI runners.
mkdir -p "$HOME/.config/keylatch"
chmod 700 "$HOME/.config/keylatch"
printf '{"version": 1, "backend": "file", "allow_insecure_file_kek": true}\n' >"$HOME/.config/keylatch/config.json"
chmod 600 "$HOME/.config/keylatch/config.json"
export KEYLATCH_ALLOW_UNSUPPORTED_BACKEND=file

echo "== keylatch setup --non-interactive --broker=auto"
if "$kl" setup --non-interactive --broker=auto >"$work/setup.out" 2>"$work/setup.err"; then
  expect "$work/setup.err" "The system broker needs systemd, and systemd is not running here."
  expect "$work/setup.err" "In-user mode protects against easy mistakes:"
  expect "$work/setup.err" "It does not protect against a process running as you:"
  expect "$work/setup.err" "Setup is complete in in-user mode."
  if grep -qF "Install it later with" "$work/setup.err"; then
    fail "setup offers a broker install that cannot work here"
  fi
else
  fail "setup exited $?"
fi
cat "$work/setup.err" >&2

echo "== keylatch setup --non-interactive --broker=yes"
if "$kl" setup --non-interactive --broker=yes >"$work/yes.out" 2>"$work/yes.err"; then
  fail "setup --broker=yes succeeded without systemd"
fi
expect "$work/yes.err" "The system broker needs systemd"

echo "== keylatch setup broker"
if "$kl" setup broker >"$work/install.out" 2>"$work/install.err"; then
  fail "setup broker succeeded without systemd"
fi
expect "$work/install.err" "the system broker needs systemd, and systemd is not running here."
expect "$work/install.err" "Keylatch runs here in in-user mode"
cat "$work/install.err" >&2
for f in /etc/systemd/system/keylatchd.socket /usr/lib/sysusers.d/keylatch.conf /etc/keylatch/root.cred; do
  [ ! -e "$f" ] || fail "a refused setup broker wrote $f"
done

echo "== postinstall"
if sh "$postinstall" >"$work/post.out" 2>&1; then
  expect "$work/post.out" "systemd is not running, so the system broker is not available here."
else
  fail "postinstall exited $?"
fi
cat "$work/post.out"

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "PASS: the in-user fallback on $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"')"
