import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { Loading, ErrorState } from '@/components/state'
import { useRequest } from '@/lib/useRequest'
import type { OnboardingChoice, OnboardingErrorCopy } from '@/lib/types'
import { OnboardingError } from './OnboardingError'
import { readOnboardingError, ui } from './onboarding'
import { StepShell, type StepProps } from './StepShell'

interface VaultOption extends OnboardingChoice {
  installed: boolean
  signed_in: boolean
  configured: boolean
}

interface VaultList {
  choices: VaultOption[]
  configured: string
}

function availability(option: VaultOption): string {
  if (option.configured) return ui('vault_in_use')
  if (!option.installed) return ui('vault_absent')
  if (!option.signed_in) return ui('vault_locked')
  return ''
}

/** Step 1: the OS keychain, 1Password or Bitwarden, in that order. */
export function StepVault(props: StepProps) {
  const list = useRequest((signal) => api.get<VaultList>('/api/onboarding/vault', { signal }))
  const [picked, setPicked] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<OnboardingErrorCopy | null>(null)

  const choose = async (vault: string) => {
    setBusy(true)
    setError(null)
    try {
      await api.post('/api/onboarding/vault', { vault })
      props.onDone()
    } catch (e) {
      setError(readOnboardingError(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <StepShell {...props}>
      {list.status === 'loading' && <Loading label={ui('vault_load')} inline />}
      {list.status === 'error' && <ErrorState error={list.error} what={ui('vault_error')} onRetry={list.reload} />}
      {list.status === 'ready' && (
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            const vault = picked ?? list.data.choices.find((c) => c.default)?.id
            if (vault) void choose(vault)
          }}
        >
          <fieldset className="space-y-2">
            <legend className="sr-only">{ui('vault_legend')}</legend>
            {list.data.choices.map((choice) => {
              const selected = (picked ?? list.data.choices.find((c) => c.default)?.id) === choice.id
              const note = availability(choice)
              return (
                <label
                  key={choice.id}
                  className="flex cursor-pointer items-start gap-3 rounded-lg border border-border bg-background px-3 py-2.5 hover:bg-accent has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring"
                >
                  <input
                    type="radio"
                    name="vault"
                    value={choice.id}
                    checked={selected}
                    onChange={() => setPicked(choice.id)}
                    className="mt-1"
                  />
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-2 text-sm font-medium text-foreground">
                      {choice.label}
                      {note && <span className="text-xs font-normal text-muted-foreground">{note}</span>}
                    </span>
                    <span className="block text-xs text-muted-foreground">{choice.hint}</span>
                  </span>
                </label>
              )
            })}
          </fieldset>
          {error && <OnboardingError error={error} />}
          <div className="flex gap-2">
            <Button type="submit" disabled={busy}>
              {busy ? ui('working') : ui('vault_use')}
            </Button>
            <Button type="button" variant="outline" onClick={props.onSkip}>
              {ui('skip')}
            </Button>
          </div>
        </form>
      )}
    </StepShell>
  )
}
