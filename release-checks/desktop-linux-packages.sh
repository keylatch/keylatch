#!/usr/bin/env bash
# Fails unless the Linux desktop .deb and .rpm carry what the keylatch package does, so
# 'keylatch setup broker' works from a desktop-only install: the broker's systemd units,
# sysusers entry and polkit policy at the same paths and modes, the keylatch and
# keylatchd programs in /usr/bin, and the install and removal scripts. Both packages must
# also declare that they provide, conflict with and replace (rpm: obsolete) keylatch.
#
# The list of files is read from the nfpm entry of .goreleaser.yml, which builds the
# keylatch package, so the two cannot drift apart. Needs yq, dpkg-deb and rpm.
#
# Usage: desktop-linux-packages.sh <deb> <rpm> [goreleaser.yml]
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/lib.sh"

deb="${1:?usage: desktop-linux-packages.sh <deb> <rpm> [goreleaser.yml]}"
rpm="${2:?usage: desktop-linux-packages.sh <deb> <rpm> [goreleaser.yml]}"
config="${3:-$here/../.goreleaser.yml}"
[[ -f "$config" ]] || die "no such file: $config"

mapfile -t configs < <(yq '.nfpms[] | select(.id == "keylatch-linux") | .contents[].dst' "$config")
((${#configs[@]} > 0)) || die "no packaged files found in $config"
programs=(/usr/bin/keylatch /usr/bin/keylatchd)

deb_list="$(dpkg-deb -c "$deb")"
rpm_list="$(rpm -qp --qf '[%{FILEMODES:perms} %{FILENAMES}\n]' "$rpm")"

deb_mode() { awk -v p="$1" '{ n = $6; sub(/^\./, "", n); if (n !~ /^\//) n = "/" n; if (n == p) print $1 }' <<<"$deb_list"; }
rpm_mode() { awk -v p="$1" '$2 == p { print $1 }' <<<"$rpm_list"; }

check_file() { # <path> <mode>
  local path="$1" want="$2" got
  got="$(deb_mode "$path")"
  [[ "$got" == "$want" ]] || die "the .deb has $path with mode '${got:-missing}', want $want"
  got="$(rpm_mode "$path")"
  [[ "$got" == "$want" ]] || die "the .rpm has $path with mode '${got:-missing}', want $want"
}
for path in "${configs[@]}"; do check_file "$path" -rw-r--r--; done
for path in "${programs[@]}"; do check_file "$path" -rwxr-xr-x; done

has_word() { grep -Eq "(^|[ ,])keylatch( |,|\$)" <<<"$2" || die "$1 does not name keylatch"; }
for field in Provides Conflicts Replaces; do
  has_word "the .deb $field" "$(dpkg-deb -f "$deb" "$field")"
done
has_word "the .rpm Provides" "$(rpm -qp --provides "$rpm" | tr '\n' ' ')"
has_word "the .rpm Conflicts" "$(rpm -qp --conflicts "$rpm" | tr '\n' ' ')"
has_word "the .rpm Obsoletes" "$(rpm -qp --obsoletes "$rpm" | tr '\n' ' ')"

# The scripts create the system user and let systemd see the units.
postinst="$(dpkg-deb -I "$deb" postinst)"
postrm="$(dpkg-deb -I "$deb" postrm)"
scripts="$(rpm -qp --scripts "$rpm")"
for text in "systemd-sysusers keylatch.conf" "systemctl daemon-reload"; do
  grep -qF "$text" <<<"$postinst" || die "the .deb install script lacks: $text"
  grep -qF "$text" <<<"$scripts" || die "the .rpm scripts lack: $text"
done
grep -qF "systemctl daemon-reload" <<<"$postrm" || die "the .deb removal script lacks: systemctl daemon-reload"

echo "desktop packages: ${#configs[@]} broker files, ${#programs[@]} programs, relations and scripts verified"
