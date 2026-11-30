#!/usr/bin/env bash
# Fail when a home-directory dotfile is tracked or staged at the repository root.
#
# Usage:
#   scripts/ci/check-no-home-dotfiles.sh              check the current repository
#   scripts/ci/check-no-home-dotfiles.sh --self-test  seed a temp repo and check the guard
set -euo pipefail

GUARDED=(.aws .bashrc .bash_profile .gitconfig .gitmodules .profile .ripgreprc .rtk .zprofile .zshrc)

check() {
  local root found
  root=$(git rev-parse --show-toplevel)
  # ls-files lists the whole index, so staged and committed paths both count.
  found=$(git -C "$root" ls-files -- "${GUARDED[@]}")
  if [ -n "$found" ]; then
    echo "check-no-home-dotfiles: home-directory dotfiles are tracked or staged at the repository root:" >&2
    echo "$found" | sed 's/^/  /' >&2
    echo "Remove them with 'git rm --cached <path>'; the root .gitignore already ignores them." >&2
    return 1
  fi
}

self_test() {
  local self tmp
  self=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
  tmp=$(mktemp -d)
  trap "rm -rf '$tmp'" EXIT
  git -C "$tmp" init -q
  mkdir -p "$tmp/sub"
  echo x > "$tmp/sub/.bashrc"
  git -C "$tmp" add sub/.bashrc
  if ! (cd "$tmp" && bash "$self") >/dev/null 2>&1; then
    echo "self-test: a nested .bashrc must pass" >&2
    exit 1
  fi
  echo x > "$tmp/.bashrc"
  git -C "$tmp" add .bashrc
  if (cd "$tmp" && bash "$self") >/dev/null 2>&1; then
    echo "self-test: a staged root .bashrc must fail" >&2
    exit 1
  fi
  git -C "$tmp" rm -q --cached .bashrc
  mkdir -p "$tmp/.aws"
  echo x > "$tmp/.aws/config"
  git -C "$tmp" add -f .aws/config
  if (cd "$tmp" && bash "$self") >/dev/null 2>&1; then
    echo "self-test: a staged .aws/config must fail" >&2
    exit 1
  fi
  echo "check-no-home-dotfiles self-test: ok"
}

case "${1:-}" in
  --self-test) self_test ;;
  "") check ;;
  *) echo "usage: $0 [--self-test]" >&2; exit 2 ;;
esac
