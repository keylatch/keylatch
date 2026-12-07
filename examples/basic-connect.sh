#!/usr/bin/env bash
set -euo pipefail

# Bootstrap keylatch configuration (creates ~/.keylatch/config.json)
keylatch setup --non-interactive --vault 1password   # or: --vault bitwarden

# Register a credential for the openrouter provider.
# Use --provider-ref to pull the key from an external store (recommended),
# or pass via stdin to avoid shell history exposure.
#
#   With 1Password:
#     keylatch connection add openrouter --provider-ref api_key=op://vault/openrouter/credential
#
#   With stdin (CI-safe):
printf '%s' "$OPENROUTER_API_KEY" | keylatch connection add openrouter -f api_key=@-
