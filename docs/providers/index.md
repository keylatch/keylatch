---
title: Provider Index
---

# Provider Index

The providers supported in Keylatch 0.1.0, organized by category.

**Trust levels:** 0 = open API, 1 = team-scoped, 2 = elevated (infra/PII), 3 = privileged (financial/identity).

`keylatch help providers` lists the same providers with their status.

## Live-proven and community

A `live-proven` template is exercised nightly against the real service, once per listed runtime mode. Every other template is `community`: it passes the schema and its own tests, but no real call backs it.

| Template | Proven in modes |
|----------|-----------------|
| `anthropic` | gateway, placeholder |
| `github` | gateway, placeholder, adapter |
| `github-app` | placeholder |
| `openai` | gateway, placeholder |
| `openrouter` | gateway |
| `stripe` | gateway |

The list is in `release-checks/live-proven.json` in the repository.

## Catalog

Every template that ships with Keylatch, with its identifier for `keylatch connection add`, how it authenticates, the runtime mode it defaults to, and its status. `unavailable` means no mode can serve the template.

| Provider | ID | Auth | Default runtime | Status |
|----------|----|------|-----------------|--------|
| Anthropic | `anthropic` | api_key | gateway | live-proven |
| Anthropic (Beta) | `anthropic-beta` | api_key | gateway | community |
| Google AI (Gemini) | `google-ai` | api_key | gateway | community |
| OpenAI | `openai` | api_key | gateway | live-proven |
| OpenRouter | `openrouter` | api_key | gateway | live-proven |
| ElevenLabs | `elevenlabs` | api_key | gateway | community |
| Replicate | `replicate` | bearer | gateway | community |
| GitHub | `github` | api_key / oauth | gateway | live-proven |
| GitHub App | `github-app` | certificate | placeholder | live-proven |
| GitLab | `gitlab` | api_key | gateway | community |
| Cloudflare | `cloudflare` | api_key | gateway | community |
| Vercel | `vercel` | api_key | gateway | community |
| AWS | `aws` | custom | unavailable | community |
| Microsoft Azure | `azure` | custom | placeholder | community |
| Google Cloud | `gcp` | custom | placeholder | community |
| HashiCorp Vault dynamic secrets | `hashicorp-vault` | custom | unavailable | community |
| Slack | `slack` | oauth | gateway | community |
| Twilio | `twilio` | api_key | gateway | community |
| HubSpot | `hubspot` | oauth | gateway | community |
| Salesforce | `salesforce` | oauth | gateway | community |
| Supabase | `supabase` | api_key | gateway | community |
| Mailchimp | `mailchimp` | api_key | gateway | community |
| Mailgun | `mailgun` | api_key | gateway | community |
| Postmark | `postmark` | api_key | gateway | community |
| SendGrid | `sendgrid` | api_key | gateway | community |
| Auth0 | `auth0` | oauth | gateway | community |
| Okta | `okta` | oauth | gateway | community |
| OAuth 2.0 refresh token | `oauth-refresh` | custom | placeholder | community |
| Datadog | `datadog` | api_key | gateway | community |
| Honeycomb | `honeycomb` | api_key | gateway | community |
| PostHog | `posthog` | api_key | gateway | community |
| Sentry | `sentry` | api_key | gateway | community |
| Stripe | `stripe` | api_key | gateway | live-proven |
| Dropbox | `dropbox` | oauth | unavailable | community |
| Google Workspace | `google_workspace` | oauth | unavailable | community |
| Cloudflare serverless database | `cloudflare-d1` | bearer | gateway | community |
| Supabase Service Role | `supabase-service-role` | bearer | gateway | community |
| Turso | `turso` | bearer | gateway | community |
| crates.io | `cargo` | api_key | placeholder | community |
| npm | `npm` | bearer | placeholder | community |
| PyPI | `pypi` | basic | placeholder | community |
| Intercom | `intercom` | oauth | gateway | community |
| Zendesk | `zendesk` | api_key | gateway | community |
| Make | `make` | api_key | gateway | community |
| n8n | `n8n` | api_key | gateway | community |
| Zapier | `zapier` | api_key | gateway | community |
| Airtable | `airtable` | api_key | gateway | community |
| Atlassian (Jira/Confluence) | `atlassian` | oauth | gateway | community |
| Linear | `linear` | api_key | gateway | community |
| Notion | `notion` | oauth | gateway | community |

The categories below add the trust level of each provider.

---

## AI

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| OpenRouter | `keylatch connection add openrouter` | `gateway` | 0 |
| Anthropic | `keylatch connection add anthropic` | `gateway` | 0 |
| OpenAI | `keylatch connection add openai` | `gateway` | 0 |
| Google AI | `keylatch connection add google-ai` | `gateway` | 0 |
| Anthropic (Beta) | `keylatch connection add anthropic-beta` | `gateway` | 0 |
| ElevenLabs | `keylatch connection add elevenlabs` | `gateway` | 0 |
| Replicate | `keylatch connection add replicate` | `gateway` | 0 |

---

## Automation

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Make | `keylatch connection add make` | `gateway` | 1 |
| n8n | `keylatch connection add n8n` | `gateway` | 1 |
| Zapier | `keylatch connection add zapier` | `gateway` | 1 |

---

## Cloud Infrastructure

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| AWS | `keylatch connection add aws` | unavailable (AWS signs every request inside the command) | 2 |
| Google Cloud | `keylatch connection add gcp` | `placeholder` (minted access token) | 2 |
| HashiCorp Vault | `keylatch connection add hashicorp-vault` | unavailable (dynamic secrets are used by the command itself) | 2 |
| Microsoft Azure | `keylatch connection add azure` | `placeholder` (minted access token) | 2 |
| Vercel | `keylatch connection add vercel` | `gateway` | 2 |

---

## Code Hosting

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| GitHub | `keylatch connection add github` | `gateway` | 2 |
| GitHub App | `keylatch connection add github-app` | `placeholder` (minted installation token) | 2 |
| GitLab | `keylatch connection add gitlab` | `gateway` | 2 |

---

## Communication

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Slack | `keylatch connection add slack` | `gateway` | 1 |
| Twilio | `keylatch connection add twilio` | `gateway` | 2 |

---

## CRM

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| HubSpot | `keylatch connection add hubspot` | `gateway` | 2 |
| Salesforce | `keylatch connection add salesforce` | `gateway` | 3 |

---

## Data

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Supabase | `keylatch connection add supabase` | `gateway` | 2 |

---

## Email

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Mailchimp | `keylatch connection add mailchimp` | `gateway` | 1 |
| Mailgun | `keylatch connection add mailgun` | `gateway` | 2 |
| Postmark | `keylatch connection add postmark` | `gateway` | 2 |
| SendGrid | `keylatch connection add sendgrid` | `gateway` | 2 |

---

## Identity

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Auth0 | `keylatch connection add auth0` | `gateway` | 3 |
| Okta | `keylatch connection add okta` | `gateway` | 3 |
| OAuth 2.0 refresh token | `keylatch connection add oauth-refresh` | `placeholder` (minted access token) | 2 |

---

## Observability

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Datadog | `keylatch connection add datadog` | `gateway` | 2 |
| Honeycomb | `keylatch connection add honeycomb` | `gateway` | 1 |
| PostHog | `keylatch connection add posthog` | `gateway` | 1 |
| Sentry | `keylatch connection add sentry` | `gateway` | 0 |

---

## Payments

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Stripe | `keylatch connection add stripe` | `gateway` | 3 |

---

## Support

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Intercom | `keylatch connection add intercom` | `gateway` | 2 |
| Zendesk | `keylatch connection add zendesk` | `gateway` | 2 |

---

## Work Management

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Airtable | `keylatch connection add airtable` | `gateway` | 1 |
| Atlassian | `keylatch connection add atlassian` | `gateway` | 1 |
| Linear | `keylatch connection add linear` | `gateway` | 1 |
| Notion | `keylatch connection add notion` | `gateway` | 1 |

---

## Storage / CDN / Workspace (Core)

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Cloudflare | `keylatch connection add cloudflare` | `gateway` | 0 |
| Dropbox | `keylatch connection add dropbox` | unavailable (no gateway actions or host slots are declared) | 0 |
| Google Workspace | `keylatch connection add google_workspace` | unavailable (no gateway actions or host slots are declared) | 0 |
| Cloudflare serverless database | `keylatch connection add cloudflare-d1` | `gateway` | 1 |
| Supabase Service Role | `keylatch connection add supabase-service-role` | `gateway` | 1 |
| Turso | `keylatch connection add turso` | `gateway` | 1 |

---

## Packages

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| crates.io | `keylatch connection add cargo` | `placeholder` | 2 |
| npm | `keylatch connection add npm` | `placeholder` | 2 |
| PyPI | `keylatch connection add pypi` | `placeholder` | 2 |

---

## What a provider allows

`keylatch policy explain <provider>` shows every mode available for a provider, and `keylatch connection show <name>` shows the hosts and request positions a connection may use. [Provider templates](../provider-templates.md) explains what a template declares.

A service with no template and one static API key needs no template: add it with `keylatch connection add --custom`. See [Connections](../get-started/connections.md#custom-services).
