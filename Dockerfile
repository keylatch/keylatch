# syntax=docker/dockerfile:1
#
# Keylatch gateway container image — multi-stage build from source.
#
# web:            oven/bun builds the embedded SPA (web/dist).
# builder:        golang:1.27-alpine compiles the CLI binary with the
#                 embedded_ui build tag, embedding the SPA from the web build
#                 via internal/ui/web/dist.
# bitwarden-cli:  downloads the open-source Bitwarden CLI (`bw`, GPL-3.0),
#                 pinned by version and SHA-256, plus its license.
# runtime:        distroless/cc (glibc, which `bw` needs), non-root user,
#                 /keylatch ENTRYPOINT, `gateway up` by default.
#
# The image runs the keylatch gateway against the user's existing Bitwarden
# or 1Password vault. It keeps no secret store of its own: the state volume
# holds configuration and keylatch's own keys only. See docs/guides/docker.md.
#
# Build locally:
#   docker build -t keylatch:dev .
#
# Goreleaser uses Dockerfile.release (not this file) — it pre-builds the
# binary outside the container and copies it in directly. See
# .goreleaser.yml `dockers` stanza. Keep the bitwarden-cli stage and the
# runtime settings of both files in step.

# -----------------------------------------------------------------------
# web — build the embedded SPA (Vite/bun).
#
# Kept as its own stage so the (slow) `bun install` layer only rebuilds
# when web/ changes, independent of Go source changes.
# -----------------------------------------------------------------------
FROM oven/bun:1.4.4 AS web

WORKDIR /src/web

# Copy manifests first to maximize layer cache hits.
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile

# Copy the rest of the web source and build.
COPY web/ .
RUN bun run build

# -----------------------------------------------------------------------
# builder — compile the Go binary with the embedded UI.
# -----------------------------------------------------------------------
FROM golang:1.27-alpine AS builder

RUN apk add --no-cache git ca-certificates bash

WORKDIR /src

# Copy module manifests first to maximize layer cache hits during
# iterative development. The `go mod download` step is cached unless
# go.mod or go.sum changes.
COPY go.mod go.sum ./
RUN go mod download

# Copy the rest of the source tree.
COPY . .

# Pull in the SPA build produced by the `web` stage before running the
# embed sync script — sync-embedded-ui.sh normally builds the SPA itself,
# so here we only need the copy step it performs (web/dist -> internal/ui/web/dist).
COPY --from=web /src/web/dist ./web/dist
RUN rm -rf internal/ui/web/dist \
    && mkdir -p internal/ui/web \
    && cp -R web/dist internal/ui/web/dist \
    && bash web/scripts/verify-bundle.sh

# Version metadata. Override with --build-arg at build time; defaults
# are usable but not informative.
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux \
    go build -trimpath -tags embedded_ui,production,release -ldflags " \
        -s -w \
        -X 'github.com/keylatch/keylatch/internal/version.Version=${VERSION}' \
        -X 'github.com/keylatch/keylatch/internal/version.Commit=${COMMIT}' \
        -X 'github.com/keylatch/keylatch/internal/version.BuildDate=${BUILD_DATE}' \
    " \
    -o /out/keylatch ./cmd/keylatch

# distroless has no shell, so the nonroot-owned home/config directory must
# be pre-created (with correct ownership) here in the builder stage and
# copied over verbatim — `RUN mkdir`/`chown` are not available in the
# runtime stage below.
RUN mkdir -p /home/nonroot/.keylatch && chmod 0700 /home/nonroot/.keylatch && chown -R 65532:65532 /home/nonroot

# -----------------------------------------------------------------------
# bitwarden-cli — the open-source `bw` build, pinned by version and SHA-256.
#
# Bitwarden publishes native builds for linux amd64 and arm64. The "oss"
# build contains only GPL-3.0 code. Its license, a source pointer and a
# package.json that SBOM tools (syft) record ship under /licenses/bitwarden-cli.
# -----------------------------------------------------------------------
FROM alpine:3.22 AS bitwarden-cli

ARG TARGETARCH
ARG BW_VERSION=2026.10.1
ARG BW_SHA256_AMD64=53384064abe7555039281bc2e6fe51846368ba60db9b7ba89de183409d7f6738
ARG BW_SHA256_ARM64=9413e412ba2f8d3b179c54314c3d2d51c0b2ec25ed17b96a98b7c2d404b6d2a7
ARG BW_LICENSE_SHA256=b98fbb37db5b23bc5cfdcd16793206a5a7120a7b01f75374e5e0888376e4691c

SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
# hadolint ignore=DL3018
RUN apk add --no-cache unzip
RUN set -eu; \
    arch="${TARGETARCH:-amd64}"; \
    case "$arch" in \
      amd64) asset="bw-oss-linux-${BW_VERSION}.zip"; sum="${BW_SHA256_AMD64}" ;; \
      arm64) asset="bw-oss-linux-arm64-${BW_VERSION}.zip"; sum="${BW_SHA256_ARM64}" ;; \
      *) echo "bitwarden-cli: no bw build for ${arch}" >&2; exit 1 ;; \
    esac; \
    base="https://github.com/bitwarden/clients/releases/download/cli-v${BW_VERSION}"; \
    wget -q -O /tmp/bw.zip "${base}/${asset}"; \
    echo "${sum}  /tmp/bw.zip" | sha256sum -c -; \
    mkdir -p /out/bin /out/licenses/bitwarden-cli; \
    unzip -q /tmp/bw.zip bw -d /out/bin; \
    chmod 0755 /out/bin/bw; \
    wget -q -O /out/licenses/bitwarden-cli/LICENSE_GPL.txt \
      "https://raw.githubusercontent.com/bitwarden/clients/cli-v${BW_VERSION}/LICENSE_GPL.txt"; \
    echo "${BW_LICENSE_SHA256}  /out/licenses/bitwarden-cli/LICENSE_GPL.txt" | sha256sum -c -; \
    printf '%s\n' \
      "Bitwarden CLI ${BW_VERSION} (bw-oss build, GPL-3.0-only), installed as /usr/local/bin/bw." \
      "Source: https://github.com/bitwarden/clients/tree/cli-v${BW_VERSION}/apps/cli" \
      "Binary: ${base}/${asset}" \
      "SHA-256: ${sum}" \
      > /out/licenses/bitwarden-cli/SOURCE.txt; \
    printf '{"name":"@bitwarden/cli","version":"%s","license":"GPL-3.0-only","homepage":"https://github.com/bitwarden/clients/tree/cli-v%s/apps/cli","description":"Bitwarden CLI, installed as /usr/local/bin/bw. Listed here so SBOM tools record it."}\n' \
      "${BW_VERSION}" "${BW_VERSION}" > /out/licenses/bitwarden-cli/package.json

# -----------------------------------------------------------------------
# runtime.
#
# distroless/cc adds glibc and libstdc++, which the bundled `bw` (a packaged
# Node.js binary) needs. Still no shell and no package manager. The
# `nonroot` variant runs as UID 65532.
# -----------------------------------------------------------------------
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

COPY --from=builder /out/keylatch /keylatch
COPY --from=bitwarden-cli /out/bin/bw /usr/local/bin/bw
COPY --from=bitwarden-cli /out/licenses/bitwarden-cli /licenses/bitwarden-cli
COPY LICENSE /licenses/keylatch/LICENSE
COPY --from=builder --chown=65532:65532 /home/nonroot /home/nonroot

# HOME and an explicit, writable config dir, declared as the state volume.
# It holds configuration and keylatch's own keys only; secret values stay
# in the user's vault. `bw` keeps its login state under /tmp, which the
# compose recipe mounts as a tmpfs, so it never reaches the volume and a
# restart starts clean.
ENV HOME=/home/nonroot
ENV KEYLATCH_CONFIG_DIR=/home/nonroot/.keylatch
ENV BITWARDENCLI_APPDATA_DIR=/tmp/bitwarden-cli
# The PID file goes to /tmp too: on the volume it would outlive the process
# and block `gateway up` after a container restart (the new process is
# PID 1 again).
ENV KEYLATCH_GATEWAY_PID=/tmp/keylatch-gateway.pid
VOLUME ["/home/nonroot/.keylatch"]

# Documentation only. 7878 = gateway. The listen address comes from the
# operator config (`gateway apply`) or KEYLATCH_GATEWAY_LISTEN, and the
# allowed callers from allow_source or KEYLATCH_GATEWAY_ALLOW_SOURCE; a
# wildcard address is refused.
EXPOSE 7878

USER nonroot:nonroot
ENTRYPOINT ["/keylatch"]
CMD ["gateway", "up"]

# `keylatch health` is a value-free self-check for container orchestrators.
# Exec form, because the image has no shell. Checked every 2 s while the
# container starts (up to 30 s), then every 10 s; three failures in a row
# mark it unhealthy.
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --start-interval=2s --retries=3 \
  CMD ["/keylatch", "health"]

LABEL org.opencontainers.image.title="keylatch"
LABEL org.opencontainers.image.description="keylatch gateway: agents get short-lived session tokens, secrets stay in your Bitwarden or 1Password vault"
LABEL org.opencontainers.image.source="https://github.com/keylatch/keylatch"
LABEL org.opencontainers.image.licenses="Apache-2.0 AND GPL-3.0-only"
