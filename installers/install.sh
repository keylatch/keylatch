#!/usr/bin/env bash
# Install keylatch from a published GitHub release on Linux.
#
# Usage: install.sh --version X.Y.Z [--prefix DIR] [--system] [--skip-signature]
#
# By default the release archive is unpacked and keylatch, keylatchd and
# docker-credential-keylatch go to --prefix (default ~/.local/bin); nothing
# needs root.
#
# --system installs the native package instead: the .deb on systems with
# apt-get, the .rpm on systems with dnf or yum. It needs root (sudo is used
# when not already root) and installs the binaries under /usr/bin together
# with the system broker's service files.
#
# The archive or package is checked against the release checksums file, and
# that file is checked with cosign (keyless, GitHub OIDC) before anything is
# installed. --skip-signature leaves only the checksum check, which proves
# integrity but not that the release pipeline built the file.
#
# KEYLATCH_RELEASE_BASE_URL overrides the download location (used by the tests).
set -euo pipefail

COSIGN_IDENTITY_REGEXP='^https://github\.com/keylatch/keylatch/\.github/workflows/(release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?|attest-release\.yml@refs/heads/main)$'
COSIGN_OIDC_ISSUER='https://token.actions.githubusercontent.com'

die() {
  echo "install: $*" >&2
  exit 1
}

version=""
prefix="${HOME}/.local/bin"
skip_signature=0
system=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) version="${2:?--version needs a value}"; shift 2 ;;
    --prefix) prefix="${2:?--prefix needs a value}"; shift 2 ;;
    --system) system=1; shift ;;
    --skip-signature) skip_signature=1; shift ;;
    *) die "unknown argument: $1" ;;
  esac
done

version="${version#v}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]] || die "--version X.Y.Z required (got '${version}')"
[[ "$(uname -s)" == "Linux" ]] || die "this installer supports Linux only"

case "$(uname -m)" in
  x86_64 | amd64) arch="amd64" ;;
  aarch64 | arm64) arch="arm64" ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

for tool in curl sha256sum; do
  command -v "$tool" >/dev/null || die "$tool is required"
done
if [[ "$skip_signature" -eq 0 ]]; then
  command -v cosign >/dev/null || die "cosign is required to verify the release; install it or pass --skip-signature"
fi

# The file to fetch and how to install it.
if [[ "$system" -eq 1 ]]; then
  if command -v apt-get >/dev/null; then
    kind=deb
  elif command -v dnf >/dev/null || command -v yum >/dev/null; then
    kind=rpm
  else
    die "--system needs apt-get, dnf or yum; install the archive into --prefix instead"
  fi
  # rpm names the architectures x86_64 and aarch64, but the release files keep
  # the Go names for both formats.
  asset="keylatch_${version}_linux_${arch}.${kind}"
  if [[ "$(id -u)" -eq 0 ]]; then
    as_root=()
  else
    command -v sudo >/dev/null || die "--system needs root or sudo"
    as_root=(sudo)
  fi
else
  for tool in tar install; do
    command -v "$tool" >/dev/null || die "$tool is required"
  done
  asset="keylatch_${version}_linux_${arch}.tar.gz"
fi

base_url="${KEYLATCH_RELEASE_BASE_URL:-https://github.com/keylatch/keylatch/releases/download}/v${version}"
sums="keylatch-${version}_checksums.txt"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
chmod 0755 "$work"

fetch() {
  curl -fsSL --proto '=https,file' -o "${work}/$1" "${base_url}/$1" || die "download failed: ${base_url}/$1"
}

fetch "$asset"
fetch "$sums"

if [[ "$skip_signature" -eq 0 ]]; then
  fetch "${sums}.sig"
  fetch "${sums}.pem"
  cosign verify-blob \
    --certificate-identity-regexp="$COSIGN_IDENTITY_REGEXP" \
    --certificate-oidc-issuer="$COSIGN_OIDC_ISSUER" \
    --certificate "${work}/${sums}.pem" \
    --signature "${work}/${sums}.sig" \
    "${work}/${sums}" >/dev/null || die "signature check failed for ${sums}"
fi

(cd "$work" && grep -F "  ${asset}" "$sums" | sha256sum --check --strict --status) \
  || die "checksum mismatch or missing entry for ${asset}"

if [[ "$system" -eq 1 ]]; then
  chmod 0644 "${work}/${asset}"
  case "$kind" in
    deb) "${as_root[@]}" apt-get install -y "${work}/${asset}" ;;
    rpm)
      if command -v dnf >/dev/null; then
        "${as_root[@]}" dnf install -y "${work}/${asset}"
      else
        "${as_root[@]}" yum install -y "${work}/${asset}"
      fi
      ;;
  esac
  echo "installed keylatch ${version} from ${asset}"
  exit 0
fi

mkdir "${work}/extract"
tar -xzf "${work}/${asset}" -C "${work}/extract"

[[ -f "${work}/extract/keylatch" ]] || die "archive has no keylatch binary"
mkdir -p "$prefix"
for bin in keylatch keylatchd docker-credential-keylatch; do
  if [[ -f "${work}/extract/${bin}" ]]; then
    install -m 0755 "${work}/extract/${bin}" "${prefix}/${bin}"
  fi
done

echo "installed keylatch ${version} to ${prefix}"
