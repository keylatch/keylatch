import copyJson from '@/lib/onboardingCopy.json'
import type {
  OnboardingCopy,
  OnboardingErrorCopy,
  OnboardingPath,
  OnboardingStatus,
  OnboardingStepCopy,
  OnboardingStepId,
} from '@/lib/types'
import { NETWORK_MESSAGE } from '@/lib/errors'

/** All onboarding text, generated from internal/onboarding. */
export const copy = copyJson as OnboardingCopy

/** A label or short message of the wizard. {name} placeholders are filled from vars. */
export function ui(key: string, vars: Record<string, string | number> = {}): string {
  const text = copy.ui[key] ?? key
  return text.replace(/\{(\w+)\}/g, (whole, name: string) => (name in vars ? String(vars[name]) : whole))
}

/** One step as GET /api/onboarding returns it. */
export interface StepState {
  id: OnboardingStepId
  status: OnboardingStatus
  title: string
  note?: string
  error?: OnboardingErrorCopy
}

/** An item only some machines show, such as the macOS Endpoint Security step. */
export interface ExtraItem {
  id: string
  title: string
  prompt: string
  hint: string
}

/** The body of GET /api/onboarding. */
export interface OnboardingState {
  path: OnboardingPath
  goos: string
  steps: StepState[]
  next?: OnboardingStepId
  complete: boolean
  extras: ExtraItem[]
  copy_path: OnboardingPath
  copy_keys: OnboardingStepId[]
}

/** The text of a step on the path the server reports. */
export function stepCopy(state: OnboardingState, id: OnboardingStepId): OnboardingStepCopy {
  return copy.paths[state.copy_path][id]
}

const GENERIC = copy.errors.find((e) => e.code === 'request_invalid') ?? {
  code: 'request_invalid',
  message: 'Something went wrong.',
  next: 'keylatch doctor',
}

/**
 * Reads a failed call as the {code, message, next} the server sends. Anything that is not
 * one of those, such as a lost connection, becomes a catalogue error that still names the
 * next command, so no failure ends without one.
 */
export function readOnboardingError(err: unknown): OnboardingErrorCopy {
  if (err && typeof err === 'object') {
    const { body, status } = err as { body?: unknown; status?: unknown }
    if (typeof body === 'string') {
      try {
        const parsed = JSON.parse(body) as Partial<OnboardingErrorCopy>
        if (typeof parsed.code === 'string' && typeof parsed.message === 'string' && typeof parsed.next === 'string') {
          return { code: parsed.code, message: parsed.message, next: parsed.next }
        }
      } catch {
        // Not JSON: fall through to the generic error.
      }
    }
    if (status === 0) return { ...GENERIC, message: NETWORK_MESSAGE }
  }
  return GENERIC
}
