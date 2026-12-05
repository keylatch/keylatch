import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import type { OnboardingErrorCopy } from '@/lib/types'
import { OnboardingError } from './OnboardingError'
import { readOnboardingError, ui } from './onboarding'
import { StepShell, type StepProps } from './StepShell'

/** Step 6: send one request and show the response with everything secret hidden. */
export function StepTry(props: StepProps) {
  const [response, setResponse] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<OnboardingErrorCopy | null>(null)

  const send = async () => {
    setBusy(true)
    setError(null)
    setResponse(null)
    try {
      const res = await api.post<{ response: string }>('/api/onboarding/try', {})
      setResponse(res.response)
    } catch (e) {
      setError(readOnboardingError(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <StepShell {...props}>
      <div className="space-y-4">
        {response !== null && (
          <div className="space-y-2">
            <p role="status" className="text-sm text-foreground">
              {props.text.done}
            </p>
            <pre aria-label={ui('try_response')} className="overflow-auto rounded-md bg-muted p-3 text-xs">
              {response}
            </pre>
          </div>
        )}
        {error && <OnboardingError error={error} />}
        <div className="flex gap-2">
          {response === null ? (
            <>
              <Button type="button" disabled={busy} onClick={() => void send()}>
                {busy ? ui('try_busy') : ui('try_send')}
              </Button>
              <Button type="button" variant="outline" disabled={busy} onClick={props.onSkip}>
                {ui('skip')}
              </Button>
            </>
          ) : (
            <>
              <Button type="button" onClick={props.onDone}>
                {ui('try_finish')}
              </Button>
              <Button type="button" variant="outline" disabled={busy} onClick={() => void send()}>
                {ui('try_again')}
              </Button>
            </>
          )}
        </div>
      </div>
    </StepShell>
  )
}
