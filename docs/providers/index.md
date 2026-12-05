---
title: Provider Index
---

# Provider Index

All 35 providers supported in Keylatch 0.1.0, organized by category.

**Trust levels:** 0 = open API, 1 = team-scoped, 2 = elevated (infra/PII), 3 = privileged (financial/identity).

For the full provider catalog with template details, see [provider-template-catalog.md](../provider-template-catalog.md).

---

## AI

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| OpenRouter | `keylatch connection add openrouter` | `gateway` | 0 |
| Anthropic | `keylatch connection add anthropic` | `gateway` | 0 |
| OpenAI | `keylatch connection add openai` | `gateway` | 0 |
| Google AI | `keylatch connection add google-ai` | `gateway` | 0 |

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

---

## Adding a provider

See [Provider Templates](../provider-templates.md) for the YAML schema and [CONTRIBUTING.md](../../CONTRIBUTING.md) for the PR workflow.
