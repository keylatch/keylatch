# Provider Template Catalog

All first-party provider templates shipped with Keylatch. Run `keylatch connection show` to see all registered providers.

## AI / LLM

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Anthropic | `anthropic` | api_key | gateway |
| Google AI (Gemini) | `google-ai` | api_key | gateway |
| OpenAI | `openai` | api_key | gateway |
| OpenRouter | `openrouter` | api_key | gateway |

**Example — OpenRouter:**
```bash
# Interactive prompt (no shell history exposure):
keylatch connection add openrouter
keylatch run openrouter -- node script.js

# Or via stdin (CI-safe):
printf '%s' "$OPENROUTER_API_KEY" | keylatch connection add openrouter -f api_key=@-
```

## Code hosting

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| GitHub | `github` | api_key / oauth | gateway |
| GitLab | `gitlab` | api_key | gateway |

**Example — GitHub:**
```bash
# Interactive prompt (no shell history exposure):
keylatch connection add github
keylatch run github -- gh repo list

# Or via stdin (CI-safe):
printf '%s' "$GITHUB_PAT" | keylatch connection add github -f api_key=@-
```

> **Note:** The GitHub App installation strategy supports the `minted` runtime: the command gets a GitHub App installation token for one repository, minted from the App key at run time and revoked when the command exits. The `aws` template does the same with STS credentials behind a loopback credential endpoint.

## Cloud infrastructure

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Cloudflare | `cloudflare` | api_key | gateway |
| Vercel | `vercel` | api_key | gateway |

## Communication

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Slack | `slack` | oauth | gateway |
| Twilio | `twilio` | api_key | gateway |

## CRM

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| HubSpot | `hubspot` | oauth | gateway |
| Salesforce | `salesforce` | oauth | gateway |

## Data / Databases

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Supabase | `supabase` | api_key | gateway |

## Email

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Mailchimp | `mailchimp` | api_key | gateway |
| Mailgun | `mailgun` | api_key | gateway |
| Postmark | `postmark` | api_key | gateway |
| SendGrid | `sendgrid` | api_key | gateway |

## Identity / Auth

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Auth0 | `auth0` | oauth | gateway |
| Okta | `okta` | oauth | gateway |

## Observability

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Datadog | `datadog` | api_key | gateway |
| Honeycomb | `honeycomb` | api_key | gateway |
| PostHog | `posthog` | api_key | gateway |
| Sentry | `sentry` | api_key | gateway |

## Payments

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Stripe | `stripe` | api_key | gateway |

## Storage

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Dropbox | `dropbox` | oauth | unavailable |
| Google Workspace | `google-workspace` | oauth | unavailable |

## Support

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Intercom | `intercom` | oauth | gateway |
| Zendesk | `zendesk` | api_key | gateway |

## Automation

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Make | `make` | api_key | gateway |
| n8n | `n8n` | api_key | gateway |
| Zapier | `zapier` | api_key | gateway |

## Work management

| Provider | ID | Auth | Default Runtime |
|----------|----|------|-----------------|
| Airtable | `airtable` | api_key | gateway |
| Atlassian (Jira/Confluence) | `atlassian` | oauth | gateway |
| Linear | `linear` | api_key | gateway |
| Notion | `notion` | oauth | gateway |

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
