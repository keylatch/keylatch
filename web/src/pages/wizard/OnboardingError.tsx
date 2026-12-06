import type { OnboardingErrorCopy } from '@/lib/types'
import { ui } from './onboarding'

/** A failed step: what went wrong, and the command to run next. */
export function OnboardingError({ error }: { error: OnboardingErrorCopy }) {
  return (
    <div role="alert" data-error-code={error.code} className="space-y-1 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm">
      <p className="text-foreground">{error.message}</p>
      <p className="text-muted-foreground">
        {ui('error_next')} <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs text-foreground">{error.next}</code>
      </p>
    </div>
  )
}
