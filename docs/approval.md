# Approval System

Keylatch's approval system lets human operators review and act on secret-access requests before they are served to an LLM session or agent process.

## Overview

When an LLM session requests a credential through the gateway, keylatch can require a human to approve the request before it proceeds. Pending requests are persisted to `~/.keylatch/approvals/` and survive restarts.

Approval decisions are made only by a human on a terminal:

- `keylatch policy approvals` and `keylatch policy approvals --deny` are **always blocked inside LLM sessions** (exit 2, SecurityBlock).
- They require an interactive terminal on stdin; piped, scripted and agent tool-call invocations are refused.
- They ask for human presence first, showing the request: a typed confirmation on the terminal, plus Touch ID, polkit or Windows Hello where the platform has one. `deny --all` asks once for the whole batch. The proof is stored in the record and covered by the signature.
- They ask for the **approver passphrase**, set once with `keylatch policy approvals`. The passphrase is read only from the terminal, never from a flag, file or environment variable.
- Every decision is signed with an Ed25519 key derived from that passphrase. An approval that is unsigned, signed with another key, or edited after signing is rejected.
- The signature covers exactly the request shown to the approver. If the request file changes between display and the passphrase prompt, nothing is signed and the command exits 2. Requester-written fields are shown with control characters removed.
- A request is valid for at most one hour; a longer expiry written into the file is refused.
- An approval can be used once, within 15 minutes of the decision.
- The gateway has no approval endpoints. Any path under `/approve` or `/approvals`, in any letter case, returns 404.
- Approval tokens must be exactly `apv_` followed by 32 lowercase hex characters; anything else is refused before any file is touched.

---

## Commands

### `keylatch policy approvals`

Set or change the approver passphrase (at least 12 characters). Changing it asks for the current passphrase first; decisions signed with the old one stop verifying. The public half of the key is stored in `approver.json` in the keylatch config directory with mode 0600; the private key and the passphrase are never stored.

```
keylatch policy approvals
```

### `keylatch policy approvals --approve <token>`

Approve a pending secret-access request by token.

```bash
TOKEN=apv_example
keylatch policy approvals --approve "$TOKEN"
keylatch policy approvals --approve "$TOKEN" --reason "reviewed and looks fine"
keylatch policy approvals --approve "$TOKEN" --json
```

| Flag | Description |
|------|-------------|
| `--reason <text>` | Record a reason (stored in the approval file for audit) |
| `--json` | Output result as JSON |

**Exit codes:**

| Code | Meaning |
|------|---------|
| 0 | Approved successfully |
| 1 | Token already approved or denied, or no approver passphrase is set |
| 2 | Blocked: LLM session detected, no interactive terminal, or wrong approver passphrase |
| 3 | Token not found or malformed |
| 5 | Unexpected error |

**Error: expired token**

If a request's TTL has elapsed, `approve` exits 1 with:
```text
approval "apv_..." expired at <timestamp> and was auto-denied
Ask the agent to re-submit.
```

---

### `keylatch policy approvals`

List all pending approval requests.

```
keylatch policy approvals
keylatch policy approvals --json
```

Output columns: `ID | PROVIDER | AGENT | REQUESTED-AT | TTL-REMAINING | STATUS`

Entries past their TTL are shown with `STATUS=expired` — they can no longer be approved and will be cleaned up by the background sweep.

| Flag | Description |
|------|-------------|
| `--json` | Output as a JSON array |

---

### `keylatch policy approvals --deny <token>`

Deny a pending secret-access request by token.

```bash
TOKEN=apv_example
keylatch policy approvals --deny "$TOKEN"
keylatch policy approvals --deny "$TOKEN" --reason "wrong environment"
keylatch policy approvals --deny "$TOKEN" --json
```

| Flag | Description |
|------|-------------|
| `--reason <text>` | Record a reason (recommended for audit trail) |
| `--json` | Output result as JSON |

---

### `keylatch policy approvals --deny --all`

Deny every pending approval in one operation.

```
keylatch policy approvals --deny --all
keylatch policy approvals --deny --all --yes
keylatch policy approvals --deny --all --yes --json
```

Without `--yes`, you are prompted:
```
Deny all 3 pending approvals? [y/N]
```

| Flag | Description |
|------|-------------|
| `--all` | Deny all pending approvals |
| `--yes` | Skip confirmation prompt |
| `--json` | Emit `{"deniedCount": N, "requestIds": [...]}` |

Race tolerance: if a request is approved or denied by another operator between the list and the deny, it is silently skipped.

---

## Approval Policy

Each connection can be configured with an `approval_mode` that determines when human approval is required.

### Modes

| Mode | Description |
|------|-------------|
| `trust` | Auto-approve every request. No human interaction needed. |
| `first-run` | Require approval for the first request per session per (actor, capability, connection) triple. Identical subsequent requests are auto-approved. |
| `prompt` | Require explicit human approval for every request. |

### Defaults

| Runtime path | Default mode |
|---|---|
| `gateway`, `placeholder`, `adapter` | `trust` |
| `minted` and value-bearing paths | `first-run` |

### Configuration

Set `approval_mode` in your connection YAML:

```yaml
# per-connection override
connections:
  openrouter:
    approval_mode: prompt   # require approval every time
  anthropic:
    approval_mode: trust    # auto-approve (gateway path already isolates)
```

When `approval_mode` is not set, the mode is derived from the runtime context via `DefaultMode`.

---

## TTL and Auto-Deny

Every approval request has an `ExpiresAt` timestamp. Requests past their TTL:

- Are shown as `STATUS=expired` in `approve list`
- Cannot be approved — `keylatch policy approvals --approve <token>` exits 1 with an actionable message
- Are permanently denied by the background sweep (run by the gateway process on a timer)
- Show `"auto-denied by TTL sweep"` in the approval file `note` field

Default TTL is **15 minutes**. The TTL is set at request creation time by the caller (gateway or broker).

---

## Audit Trail

Every approval or denial is recorded:
- The approval file at `~/.keylatch/approvals/<token>.json` stores `status`, `note`, `actor`, timestamps, `decided_at` and the approver `signature`.
- The keylatch audit log captures the decision event.

Use `keylatch audit` to inspect the audit log.
