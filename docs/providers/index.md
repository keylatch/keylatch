---
title: Provider Index
since: 0.1.0
---

# Provider Index

All 35 providers supported in Keylatch 0.1.0, organized by category.

**Trust levels:** 0 = open API, 1 = team-scoped, 2 = elevated (infra/PII), 3 = privileged (financial/identity).

For the full provider catalog with template details, see [provider-template-catalog.md](../provider-template-catalog.md).

---

## AI

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| OpenRouter | `keylatch connection add openrouter api_key YOUR_KEY` | `gateway` | 0 |
| Anthropic | `keylatch connection add anthropic api_key YOUR_KEY` | `gateway` | 0 |
| OpenAI | `keylatch connection add openai api_key YOUR_KEY` | `gateway` | 0 |
| Google AI | `keylatch connection add google-ai api_key YOUR_KEY` | `gateway` | 0 |

---

## Automation

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Make | `keylatch connection add make api_key YOUR_KEY` | `gateway` | 1 |
| n8n | `keylatch connection add n8n api_key YOUR_KEY` | `gateway` | 1 |
| Zapier | `keylatch connection add zapier api_key YOUR_KEY` | `gateway` | 1 |

---

## Cloud Infrastructure

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Vercel | `keylatch connection add vercel api_token YOUR_KEY` | `gateway` | 2 |

---

## Code Hosting

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| GitHub | `keylatch connection add github token YOUR_TOKEN` | `gateway` | 2 |
| GitLab | `keylatch connection add gitlab access_token YOUR_TOKEN` | `gateway` | 2 |

---

## Communication

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Slack | `keylatch connection add slack bot_token YOUR_TOKEN` | `gateway` | 1 |
| Twilio | `keylatch connection add twilio account_sid YOUR_SID` | `gateway` | 2 |

---

## CRM

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| HubSpot | `keylatch connection add hubspot access_token YOUR_TOKEN` | `gateway` | 2 |
| Salesforce | `keylatch connection add salesforce client_id YOUR_ID` | `gateway` | 3 |

---

## Data

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Supabase | `keylatch connection add supabase service_role_key YOUR_KEY` | `gateway` | 2 |

---

## Email

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Mailchimp | `keylatch connection add mailchimp api_key YOUR_KEY` | `gateway` | 1 |
| Mailgun | `keylatch connection add mailgun api_key YOUR_KEY` | `gateway` | 2 |
| Postmark | `keylatch connection add postmark server_token YOUR_TOKEN` | `gateway` | 2 |
| SendGrid | `keylatch connection add sendgrid api_key YOUR_KEY` | `gateway` | 2 |

---

## Identity

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Auth0 | `keylatch connection add auth0 client_id YOUR_ID` | `gateway` | 3 |
| Okta | `keylatch connection add okta api_token YOUR_TOKEN` | `gateway` | 3 |

---

## Observability

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Datadog | `keylatch connection add datadog api_key YOUR_KEY` | `gateway` | 2 |
| Honeycomb | `keylatch connection add honeycomb api_key YOUR_KEY` | `gateway` | 1 |
| PostHog | `keylatch connection add posthog personal_api_key YOUR_KEY` | `gateway` | 1 |
| Sentry | `keylatch connection add sentry auth_token YOUR_TOKEN` | `gateway` | 0 |

---

## Payments

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Stripe | `keylatch connection add stripe secret_key YOUR_KEY` | `gateway` | 3 |

---

## Support

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Intercom | `keylatch connection add intercom access_token YOUR_TOKEN` | `gateway` | 2 |
| Zendesk | `keylatch connection add zendesk api_token YOUR_TOKEN` | `gateway` | 2 |

---

## Work Management

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Airtable | `keylatch connection add airtable api_key YOUR_KEY` | `gateway` | 1 |
| Atlassian | `keylatch connection add atlassian api_token YOUR_TOKEN` | `gateway` | 1 |
| Linear | `keylatch connection add linear api_key YOUR_KEY` | `gateway` | 1 |
| Notion | `keylatch connection add notion api_key YOUR_KEY` | `gateway` | 1 |

---

## Storage / CDN / Workspace (Core)

| Name | `keylatch connection add` example | Preferred runtime mode | Trust level |
|------|---------------------------|------------------------|:-----------:|
| Cloudflare | `keylatch connection add cloudflare api_token YOUR_TOKEN` | `gateway` | 0 |
| Dropbox | `keylatch connection add dropbox access_token YOUR_TOKEN` | unavailable (no gateway actions or host slots are declared) | 0 |
| Google Workspace | `keylatch connection add google_workspace oauth_credentials YOUR_CREDS` | unavailable (no gateway actions or host slots are declared) | 0 |

---

## Adding a provider

See [Provider Templates](../provider-templates.md) for the YAML schema and [CONTRIBUTING.md](../../CONTRIBUTING.md) for the PR workflow.
