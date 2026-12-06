import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { Loading, ErrorState } from '@/components/state'
import { useRequest } from '@/lib/useRequest'
import type { OnboardingErrorCopy } from '@/lib/types'
import { OnboardingError } from './OnboardingError'
import { readOnboardingError, ui, type ExtraItem } from './onboarding'
import { StepShell, type StepProps } from './StepShell'

interface BrokerInfo {
  installed: boolean
  available: boolean
  note: string
  adopt: string
}

/** Extras the flow returns for this system, shown as they come: nothing here names one. */
function Extras({ items }: { items: ExtraItem[] }) {
  if (items.length === 0) return null
  return (
    <ul className="space-y-2" aria-label={ui('extras_label')}>
      {items.map((x) => (
        <li key={x.id} data-extra={x.id} className="space-y-1 rounded-lg border border-border bg-muted/40 px-3 py-2.5">
          <p className="text-sm font-medium text-foreground">{x.title}</p>
          <p className="text-sm text-foreground">{x.prompt}</p>
          <p className="text-xs text-muted-foreground">{x.hint}</p>
        </li>
      ))}
    </ul>
  )
}

/** Step 3: install the system broker. The operating system asks for permission. */
export function StepBroker({ extras, ...props }: StepProps & { extras: ExtraItem[] }) {
  const info = useRequest((signal) => api.get<BrokerInfo>('/api/onboarding/broker', { signal }))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<OnboardingErrorCopy | null>(null)

  const answer = async (install: boolean) => {
    setBusy(true)
    setError(null)
    try {
      await api.post('/api/onboarding/broker', { install })
      props.onDone()
    } catch (e) {
      setError(readOnboardingError(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <StepShell {...props} aside={<Extras items={extras} />}>
      {info.status === 'loading' && <Loading label={ui('broker_load')} inline />}
      {info.status === 'error' && <ErrorState error={info.error} what={ui('broker_error')} onRetry={info.reload} />}
      {info.status === 'ready' && !info.data.available && (
        <div className="space-y-3">
          <p role="status" className="rounded-md border border-border bg-muted px-3 py-2 text-sm text-muted-foreground">
            {info.data.note}
          </p>
          <Button type="button" onClick={props.onSkip}>
            {ui('continue')}
          </Button>
        </div>
      )}
      {info.status === 'ready' && info.data.available && (
        <div className="space-y-3">
          {busy && (
            <p role="status" className="text-sm text-muted-foreground">
              {ui('broker_wait')}
            </p>
          )}
          {error && <OnboardingError error={error} />}
          <div className="flex gap-2">
            <Button type="button" disabled={busy} onClick={() => void answer(true)}>
              {ui('broker_go')}
            </Button>
            <Button type="button" variant="outline" disabled={busy} onClick={() => void answer(false)}>
              {ui('broker_no')}
            </Button>
          </div>
        </div>
      )}
    </StepShell>
  )
}
