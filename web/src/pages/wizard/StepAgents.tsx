import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { Loading, ErrorState } from '@/components/state'
import { useRequest } from '@/lib/useRequest'
import type { OnboardingErrorCopy } from '@/lib/types'
import { OnboardingError } from './OnboardingError'
import { readOnboardingError, ui } from './onboarding'
import { StepShell, type StepProps } from './StepShell'

interface Agent {
  id: string
  name: string
  present: boolean
  installed: boolean
}

interface AgentResult {
  id: string
  changed: boolean
  written: boolean
  diffs?: string[]
}

/** Step 4: the agents found on this machine as a checklist, with the change shown before it is written. */
export function StepAgents(props: StepProps) {
  const list = useRequest((signal) => api.get<{ agents: Agent[] }>('/api/onboarding/agents', { signal }))
  const [chosen, setChosen] = useState<Record<string, boolean> | null>(null)
  const [review, setReview] = useState<AgentResult[] | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<OnboardingErrorCopy | null>(null)

  const agents = list.status === 'ready' ? list.data.agents : []
  // Agents found here and not yet set up start checked.
  const isChecked = (a: Agent) => chosen?.[a.id] ?? (a.present && !a.installed)
  const ids = agents.filter(isChecked).map((a) => a.id)

  const send = async (dryRun: boolean) => {
    setBusy(true)
    setError(null)
    try {
      const res = await api.post<{ results: AgentResult[] }>('/api/onboarding/agents', { agents: ids, dry_run: dryRun })
      if (dryRun) setReview(res.results ?? [])
      else props.onDone()
    } catch (e) {
      setError(readOnboardingError(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <StepShell {...props}>
      {list.status === 'loading' && <Loading label={ui('agents_load')} inline />}
      {list.status === 'error' && <ErrorState error={list.error} what={ui('agents_error')} onRetry={list.reload} />}
      {list.status === 'ready' && (
        <div className="space-y-4">
          <fieldset className="space-y-2">
            <legend className="sr-only">Agents</legend>
            {agents.map((a) => (
              <label key={a.id} className="flex cursor-pointer items-center gap-3 rounded-lg border border-border bg-background px-3 py-2 has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring">
                <input
                  type="checkbox"
                  checked={isChecked(a)}
                  onChange={(e) => {
                    setReview(null)
                    setChosen({ ...(chosen ?? {}), [a.id]: e.target.checked })
                  }}
                />
                <span className="flex-1 text-sm font-medium text-foreground">{a.name}</span>
                <span className="text-xs text-muted-foreground">{a.installed ? ui('agents_done') : a.present ? ui('agents_found') : ui('agents_none')}</span>
              </label>
            ))}
          </fieldset>

          {review && (
            <div className="space-y-2" aria-label={ui('agents_diffs')}>
              {review.map((r) => (
                <div key={r.id} className="space-y-1">
                  <p className="text-sm font-medium text-foreground">{agents.find((a) => a.id === r.id)?.name ?? r.id}</p>
                  {r.changed ? (
                    (r.diffs ?? []).map((d, i) => (
                      <pre key={i} className="max-h-48 overflow-auto rounded-md bg-muted p-2 text-xs">
                        {d}
                      </pre>
                    ))
                  ) : (
                    <p className="text-xs text-muted-foreground">{ui('agents_same')}</p>
                  )}
                </div>
              ))}
            </div>
          )}

          {error && <OnboardingError error={error} />}
          <div className="flex gap-2">
            {review ? (
              <Button type="button" disabled={busy} onClick={() => void send(false)}>
                {busy ? ui('working') : ui('agents_apply')}
              </Button>
            ) : (
              <Button type="button" disabled={busy || ids.length === 0} onClick={() => void send(true)}>
                {busy ? ui('agents_check') : ui('agents_review')}
              </Button>
            )}
            <Button type="button" variant="outline" disabled={busy} onClick={props.onSkip}>
              {ui('skip')}
            </Button>
          </div>
        </div>
      )}
    </StepShell>
  )
}
