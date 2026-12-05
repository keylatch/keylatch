import { useCallback, useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { Loading } from '@/components/state'
import type { OnboardingErrorCopy } from '@/lib/types'
import { OnboardingError } from './OnboardingError'
import { readOnboardingError } from './onboarding'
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

  useEffect(() => {
    void run()
  }, [run])

  return (
    <StepShell {...props}>
      <div className="space-y-4">
        {running && <Loading label="Checking your setup" inline />}
        {error && <OnboardingError error={error} />}
        {result && !running && (
          <div className="space-y-3">
            <p role="status" className="text-sm text-foreground">
              {result.healthy ? props.text.done : `${result.passed} of ${result.total} checks passed.`}
            </p>
            {result.problems.length > 0 && (
              <ul className="space-y-2" aria-label="Problems">
                {result.problems.map((p) => (
                  <li key={p.name} className="space-y-0.5 rounded-lg border border-border bg-background px-3 py-2">
                    <p className="text-sm font-medium text-foreground">{p.name}</p>
                    <p className="text-sm text-muted-foreground">{p.detail}</p>
                    {p.fix && (
                      <p className="text-sm text-muted-foreground">
                        Fix: <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs text-foreground">{p.fix}</code>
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
            Continue
          </Button>
          <Button type="button" variant="outline" disabled={running} onClick={() => void run()}>
            Check again
          </Button>
        </div>
      </div>
    </StepShell>
  )
}
