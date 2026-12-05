import { useState, type ReactNode } from 'react'
import { CheckCircle2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import type { OnboardingStepCopy } from '@/lib/types'
import { OnboardingError } from './OnboardingError'
import { ui, type StepState } from './onboarding'
import { StepHeading } from './StepHeading'

export interface StepProps {
  step: StepState
  text: OnboardingStepCopy
  /** The step worked: refresh the state and move on. */
  onDone: () => void
  /** Leave the step as it is and move on. */
  onSkip: () => void
  /** The person chose to do a done step again. */
  onAgain?: () => void
  focusHeading: boolean
}

interface ShellProps extends StepProps {
  /** Shown above the step's own controls, for items such as the macOS extras. */
  aside?: ReactNode
  children: ReactNode
}

/**
 * The frame every step shares: its title, prompt and hint from the shared copy, what an
 * earlier run left behind (done, skipped, failed with its next command) and, for a step
 * that is already done, a way to move on without doing it again.
 */
export function StepShell({ step, text, onSkip, onAgain, focusHeading, aside, children }: ShellProps) {
  const [again, setAgain] = useState(false)
  const done = step.status === 'done' && !again

  return (
    <div className="space-y-5" data-step={step.id} data-status={step.status}>
      <div className="space-y-1">
        <StepHeading focusOnMount={focusHeading}>{text.title}</StepHeading>
        {text.prompt && <p className="text-sm font-medium text-foreground">{text.prompt}</p>}
        {text.hint && <p className="text-sm text-muted-foreground">{text.hint}</p>}
      </div>

      {done ? (
        <div className="space-y-3">
          <p
            role="status"
            className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-700 dark:border-emerald-800/50 dark:bg-emerald-950/30 dark:text-emerald-300"
          >
            <CheckCircle2 size={16} aria-hidden="true" />
            {text.done}
          </p>
          <div className="flex gap-2">
            <Button type="button" onClick={onSkip}>
              {ui('continue')}
            </Button>
            <Button type="button" variant="outline" onClick={() => {
                setAgain(true)
                onAgain?.()
              }}>
              {ui('do_again')}
            </Button>
          </div>
        </div>
      ) : (
        <>
          {step.status === 'skipped' && step.note && (
            <p role="status" className="rounded-md border border-border bg-muted px-3 py-2 text-sm text-muted-foreground">
              {step.note}
            </p>
          )}
          {step.status === 'failed' && step.error && <OnboardingError error={step.error} />}
          {children}
        </>
      )}
      {aside}
    </div>
  )
}
