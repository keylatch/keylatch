/**
 * Shared TypeScript interfaces for the keylatch UI.
 *
 * Security invariants enforced at type level:
 * - No `value` field on any type (value-free principle).
 * - No `direct_run` in any RuntimeMode union.
 * - MaskedField props deliberately excludes `value`.
 */

// ── Runtime modes ────────────────────────────────────────────────────────────

/**
 * Valid runtime modes for keylatch: the five user-facing modes.
 * "raw" is internal and, like "direct_run" and "unrestricted", is intentionally
 * absent from this union.
 */
export type RuntimeMode =
  | 'gateway'
  | 'placeholder'
  | 'adapter'
  | 'minted'
  | 'contained'

// @ts-expect-error -- compile-time guard: 'direct_run' must NOT be assignable to RuntimeMode
// eslint-disable-next-line @typescript-eslint/no-unused-vars
const _directRunGuard: RuntimeMode = 'direct_run'

// ── Connection ───────────────────────────────────────────────────────────────

export interface Connection {
  /** Unique connection name. */
  name: string
  /** Provider identifier (e.g. "openrouter", "github"). */
  provider: string
  /** Human-readable status. */
  status: ConnectionStatus
  /** ISO-8601 expiry date, if known. */
  expiresAt?: string
  /** ISO-8601 last-tested timestamp. */
  lastTestedAt?: string
  /** Risk classification for this connection. */
  risk: RiskLevel
  /** Per-connection approval policy override. "" or absent means "use global default". */
  approval_policy?: string
  /**
   * NOTE: `value` is intentionally absent. The API never returns credential
   * values; only the vault holds them.
   */
}

export type ConnectionStatus = 'ok' | 'error' | 'untested' | 'expired' | 'warning'

export type RiskLevel = 'low' | 'medium' | 'high'

// ── Approval ─────────────────────────────────────────────────────────────────

export interface Approval {
  /** Opaque approval token. */
  token: string
  /** Connection name the approval is for. */
  connection: string
  actor: string
  capability: string
  summary: string
  request_hash: string
  digest: string
  status: string
  /** ISO-8601 expiry timestamp. */
  expires_at: string
  /** ISO-8601 creation timestamp. */
  created_at: string
}

// ── Gateway ──────────────────────────────────────────────────────────────────

export interface GatewayStatus {
  running: boolean
  pid?: number
  bind?: string
  activeTokens: number
}

export interface GatewayToken {
  accessor: string
  actor: string
  capabilities: string[]
  expiresAt: string
  llmSession: boolean
  /**
   * NOTE: the raw JWT is never included here. `accessor` is the only identifier.
   */
}

// ── Status ───────────────────────────────────────────────────────────────────

export interface ServerStatus {
  ok: boolean
  scope: string
  demo: boolean
  demoBanner?: string
}

// ── Doctor / runtime ─────────────────────────────────────────────────────────

export interface DoctorResult {
  connection: string
  runtimeMode: RuntimeMode
  healthy: boolean
  message: string
}

// ── Dashboard health pill ─────────────────────────────────────────────────────

/**
 * ReadinessPillState drives the "Ready for agents" pill on the Dashboard.
 *
 * - not_ready: no verified provider, daemon not running, or no KEK configured.
 * - ready: daemon running + KEK loaded + at least one provider verified.
 * - degraded: ready conditions met but at least one provider is returning errors.
 */
export type ReadinessPillState = 'not_ready' | 'ready' | 'degraded'

export interface ReadinessPill {
  state: ReadinessPillState
  /** Human-readable missing item label (only present when state === 'not_ready'). */
  missingItem?: string
  /** Backend name that is failing (only present when state === 'degraded'). */
  failingBackend?: string
}

// ── Onboarding copy ──────────────────────────────────────────────────────────

/**
 * Shape of onboardingCopy.json, generated from internal/onboarding. Do not edit
 * the JSON by hand: run `go generate ./internal/onboarding`.
 */
export type OnboardingStepId =
  | 'vault'
  | 'connect'
  | 'broker'
  | 'agents'
  | 'check'
  | 'try'

export type OnboardingPath = 'cli' | 'docker' | 'desktop'

export type OnboardingStatus =
  | 'pending'
  | 'done'
  | 'skipped'
  | 'failed'
  | 'not-applicable'

export interface OnboardingChoice {
  /** The value of the matching `setup` flag, e.g. `keychain`. */
  id: string
  label: string
  hint: string
  default?: boolean
}

export interface OnboardingStepCopy {
  title: string
  prompt: string
  hint: string
  choices?: OnboardingChoice[]
  command?: string
  flag?: string
  done: string
  skipped?: string
  not_applicable?: string
}

export interface OnboardingErrorCopy {
  code: string
  message: string
  /** The command to run next. */
  next: string
}

export interface OnboardingCopy {
  /** Labels and short messages around the step text, keyed by name. */
  ui: Record<string, string>
  steps: OnboardingStepId[]
  statuses: OnboardingStatus[]
  paths: Record<OnboardingPath, Record<OnboardingStepId, OnboardingStepCopy>>
  errors: OnboardingErrorCopy[]
  extras: {
    id: string
    path: OnboardingPath
    goos: string
    title: string
    prompt: string
    hint: string
    visible_by_default: boolean
  }[]
  hints: { desktop_app: string; quarantine: string; smartscreen: string }
  setup_flags: { flag: string; values?: string[] }[]
  docker_command_prefixes: string[]
  broker_unavailable: string
}
