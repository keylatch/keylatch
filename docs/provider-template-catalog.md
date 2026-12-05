# Provider Template Catalog

All first-party provider templates shipped with Keylatch. Run `keylatch help providers` to see all registered providers.

## Live-proven and community

The **Status** column says how far a template is proven. A `live-proven` template is exercised nightly against the real service, once per supported runtime mode, by the suite in `tests/live`. Every other template is `community`: it passes the schema and its own tests, but no real call backs it. The proven templates and their modes are listed in `release-checks/live-proven.json`; `keylatch help providers` shows the same status.

## AI / LLM

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Anthropic | `anthropic` | api_key | gateway | live-proven |
| Anthropic (Beta) | `anthropic-beta` | api_key | gateway | community |
| Google AI (Gemini) | `google-ai` | api_key | gateway | community |
| OpenAI | `openai` | api_key | gateway | live-proven |
| OpenRouter | `openrouter` | api_key | gateway | live-proven |
| ElevenLabs | `elevenlabs` | api_key | gateway | community |
| Replicate | `replicate` | bearer | gateway | community |

**Example — OpenRouter:**
```bash
# Interactive prompt (no shell history exposure):
keylatch connection add openrouter
keylatch run openrouter -- node script.js

# Or via stdin (CI-safe):
printf '%s' "$OPENROUTER_API_KEY" | keylatch connection add openrouter -f api_key=@-
```

## Code hosting

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| GitHub | `github` | api_key / oauth | gateway | live-proven |
| GitHub App | `github-app` | certificate | placeholder | live-proven |
| GitLab | `gitlab` | api_key | gateway | community |

**Example — GitHub:**
```bash
# Interactive prompt (no shell history exposure):
keylatch connection add github
keylatch run github -- gh repo list

# Or via stdin (CI-safe):
printf '%s' "$GITHUB_PAT" | keylatch connection add github -f api_key=@-
```

> **Note:** Minting connections are served through placeholder sessions. For GitHub App, `keylatchd` mints an installation token for one repository from the App key and revokes it when the command exits; the command holds a placeholder. The `gcp`, `azure` and `oauth-refresh` templates work the same way with short-lived access tokens. `aws` and `hashicorp-vault` are listed and unavailable. See [Minted credentials through placeholders](runtime-modes.md#minted-credentials-through-placeholders).

## Cloud infrastructure

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Cloudflare | `cloudflare` | api_key | gateway | community |
| Vercel | `vercel` | api_key | gateway | community |
| AWS | `aws` | custom | unavailable | community |
| Microsoft Azure | `azure` | custom | placeholder | community |
| Google Cloud | `gcp` | custom | placeholder | community |
| HashiCorp Vault dynamic secrets | `hashicorp-vault` | custom | unavailable | community |

## Communication

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Slack | `slack` | oauth | gateway | community |
| Twilio | `twilio` | api_key | gateway | community |

## CRM

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| HubSpot | `hubspot` | oauth | gateway | community |
| Salesforce | `salesforce` | oauth | gateway | community |

## Data / Databases

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Supabase | `supabase` | api_key | gateway | community |

## Email

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Mailchimp | `mailchimp` | api_key | gateway | community |
| Mailgun | `mailgun` | api_key | gateway | community |
| Postmark | `postmark` | api_key | gateway | community |
| SendGrid | `sendgrid` | api_key | gateway | community |

## Identity / Auth

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Auth0 | `auth0` | oauth | gateway | community |
| Okta | `okta` | oauth | gateway | community |
| OAuth 2.0 refresh token | `oauth-refresh` | custom | placeholder | community |

## Observability

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Datadog | `datadog` | api_key | gateway | community |
| Honeycomb | `honeycomb` | api_key | gateway | community |
| PostHog | `posthog` | api_key | gateway | community |
| Sentry | `sentry` | api_key | gateway | community |

## Payments

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Stripe | `stripe` | api_key | gateway | live-proven |

## Storage

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Dropbox | `dropbox` | oauth | unavailable | community |
| Google Workspace | `google_workspace` | oauth | unavailable | community |
| Cloudflare serverless database | `cloudflare-d1` | bearer | gateway | community |
| Supabase Service Role | `supabase-service-role` | bearer | gateway | community |
| Turso | `turso` | bearer | gateway | community |

## Packages

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| crates.io | `cargo` | api_key | placeholder | community |
| npm | `npm` | bearer | placeholder | community |
| PyPI | `pypi` | basic | placeholder | community |

## Support

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Intercom | `intercom` | oauth | gateway | community |
| Zendesk | `zendesk` | api_key | gateway | community |

## Automation

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Make | `make` | api_key | gateway | community |
| n8n | `n8n` | api_key | gateway | community |
| Zapier | `zapier` | api_key | gateway | community |

## Work management

| Provider | ID | Auth | Default Runtime | Status |
|----------|----|------|-----------------|--------|
| Airtable | `airtable` | api_key | gateway | community |
| Atlassian (Jira/Confluence) | `atlassian` | oauth | gateway | community |
| Linear | `linear` | api_key | gateway | community |
| Notion | `notion` | oauth | gateway | community |

---

## Runtime modes per provider

Most providers default to `gateway` — credentials are injected via the local gateway with schema validation. Run `keylatch policy explain <provider>` to see all modes available for a specific provider:

```bash
keylatch policy explain openrouter
keylatch policy explain openrouter --json
```

## Adding a custom provider

Copy an existing template from `templates/providers/` as the starting point:

```bash
cp templates/providers/core/aws.yaml templates/providers/community/my-provider.yaml
```

Then validate against the schema:

```bash
go test ./internal/cmd/regvalidate
```

See [provider-templates.md](./provider-templates.md) for the full template format reference.

To use a service that has no template with one static API key, you do not need a
template: add it with `keylatch connection add --custom`. See [custom-secrets.md](./custom-secrets.md).
