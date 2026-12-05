import { useCallback, useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { Loading } from '@/components/state'
import type { OnboardingErrorCopy } from '@/lib/types'
import { OnboardingError } from './OnboardingError'
import { readOnboardingError, ui } from './onboarding'
import { StepShell, type StepProps } from './StepShell'

interface Problem {
  name: string
  detail: string
  fix?: string
  warn?: boolean
}

interface CheckResult {
  healthy: boolean
  passed: number
  total: number
  problems: Problem[]
}

/** Step 5: the doctor summary, showing only what failed and the command that fixes it. */
export function StepCheck(props: StepProps) {
  const [result, setResult] = useState<CheckResult | null>(null)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState<OnboardingErrorCopy | null>(null)

  const run = useCallback(async () => {
    setRunning(true)
    setError(null)
    try {
      const res = await api.post<{ ok: boolean; check: CheckResult }>('/api/onboarding/check', {})
      setResult(res.check)
    } catch (e) {
      setResult(null)
      setError(readOnboardingError(e))
    } finally {
      setRunning(false)
    }
  }, [])

  // A step that is already done does not run doctor again until the person asks.
  const alreadyDone = props.step.status === 'done'
  useEffect(() => {
    if (!alreadyDone) void run()
  }, [run, alreadyDone])

  return (
    <StepShell {...props} onAgain={() => void run()}>
      <div className="space-y-4">
        {running && <Loading label={ui('check_run')} inline />}
        {error && <OnboardingError error={error} />}
        {result && !running && (
          <div className="space-y-3">
            <p role="status" className="text-sm text-foreground">
              {result.healthy ? props.text.done : ui('check_count', { passed: result.passed, total: result.total })}
            </p>
            {result.problems.length > 0 && (
              <ul className="space-y-2" aria-label={ui('check_list')}>
                {result.problems.map((p) => (
                  <li key={p.name} className="space-y-0.5 rounded-lg border border-border bg-background px-3 py-2">
                    <p className="text-sm font-medium text-foreground">{p.name}</p>
                    <p className="text-sm text-muted-foreground">{p.detail}</p>
                    {p.fix && (
                      <p className="text-sm text-muted-foreground">
                        {ui('fix')} <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs text-foreground">{p.fix}</code>
                      </p>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        <div className="flex gap-2">
          <Button type="button" disabled={running} onClick={props.onDone}>
            {ui('continue')}
          </Button>
          <Button type="button" variant="outline" disabled={running} onClick={() => void run()}>
            {ui('check_again')}
          </Button>
        </div>
      </div>
    </StepShell>
  )
}
