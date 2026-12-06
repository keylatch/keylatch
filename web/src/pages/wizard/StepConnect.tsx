// StepConnect — catalog search, then the key, then one verify call.
import { useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { ProviderBadge } from '@/components/ProviderBadge'
import { api } from '@/lib/api'
import { Loading, ErrorState } from '@/components/state'
import type { OnboardingErrorCopy } from '@/lib/types'
import { OnboardingError } from './OnboardingError'
import { readOnboardingError, ui } from './onboarding'
import { StepShell, type StepProps } from './StepShell'

interface Field {
  name: string
  label?: string
  required: boolean
  /** False for a field that holds no secret, which is kept after a failed attempt. */
  secret?: boolean
}

interface Provider {
  slug: string
  display_name: string
  category: string
  fields: Field[]
}

/** Step 2: find a provider in the catalog, paste its key, and let keylatch check it. */
export function StepConnect(props: StepProps) {
  const [query, setQuery] = useState('')
  const [results, setResults] = useState<Provider[] | null>(null)
  const [searchError, setSearchError] = useState<{ error: unknown } | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [selected, setSelected] = useState<Provider | null>(null)
  const [values, setValues] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<OnboardingErrorCopy | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    const timer = setTimeout(() => {
      api
        .get<{ results: Provider[] }>(`/api/onboarding/connect/search?q=${encodeURIComponent(query)}`, { signal: controller.signal })
        .then((r) => {
          setResults(r.results)
          setSearchError(null)
        })
        .catch((e: unknown) => {
          if (!controller.signal.aborted) setSearchError({ error: e })
        })
    }, query ? 200 : 0)
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [query, attempt])

  const connect = async () => {
    if (!selected) return
    setBusy(true)
    setError(null)
    try {
      await api.post('/api/onboarding/connect', { provider: selected.slug, fields: values })
      props.onDone()
    } catch (e) {
      setError(readOnboardingError(e))
    } finally {
      // The key has left the page, or never made it: either way it is not kept in state.
      // A field that holds no secret stays, so a retry does not ask for it again.
      setValues((v) => Object.fromEntries((selected.fields ?? []).filter((f) => f.secret === false && v[f.name]).map((f) => [f.name, v[f.name]])))
      setBusy(false)
    }
  }

  const ready = selected !== null && selected.fields.every((f) => !f.required || (values[f.name] ?? '').trim() !== '')

  if (selected) {
    return (
      <StepShell {...props}>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            void connect()
          }}
        >
          <div className="flex items-center gap-3">
            <ProviderBadge provider={selected.slug} className="h-8 w-8 text-xs" />
            <div>
              <h2 className="text-base font-semibold text-foreground">Connect {selected.display_name}</h2>
              <p className="text-xs capitalize text-muted-foreground">{selected.category}</p>
            </div>
          </div>
          {selected.fields.map((field, i) => (
            <div key={field.name} className="space-y-1.5">
              <Label htmlFor={`field-${field.name}`}>
                {field.label ?? field.name}
                {field.required && <span className="text-destructive" aria-hidden="true"> *</span>}
              </Label>
              <Input
                id={`field-${field.name}`}
                type="password"
                autoComplete="new-password"
                required={field.required}
                aria-required={field.required}
                autoFocus={i === 0}
                value={values[field.name] ?? ''}
                onChange={(e) => setValues((v) => ({ ...v, [field.name]: e.target.value }))}
              />
            </div>
          ))}
          <p className="text-xs text-muted-foreground">{ui('connect_ref')}</p>
          {error && <OnboardingError error={error} />}
          <div className="flex gap-2">
            <Button type="submit" disabled={!ready || busy}>
              {busy ? ui('connect_busy') : ui('connect_go')}
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                setSelected(null)
                setValues({})
                setError(null)
              }}
            >
              {ui('connect_pick')}
            </Button>
          </div>
        </form>
      </StepShell>
    )
  }

  return (
    <StepShell {...props}>
      <div className="space-y-4">
        <Input
          type="search"
          placeholder={ui('connect_hint')}
          aria-label={ui('connect_find')}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        {searchError && (
          <ErrorState
            error={searchError.error}
            what={ui('connect_err')}
            onRetry={() => {
              setSearchError(null)
              setResults(null)
              setAttempt((n) => n + 1)
            }}
          />
        )}
        {!results && !searchError && <Loading label={ui('connect_load')} inline />}
        {results && !searchError && (
          <ul className="flex flex-col gap-1.5" aria-label={ui('connect_list')}>
            {results.map((p) => (
              <li key={p.slug}>
                <button
                  type="button"
                  className="flex w-full items-center gap-3 rounded-lg border border-border bg-background px-3 py-2.5 text-left transition-colors hover:border-primary/30 hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  onClick={() => setSelected(p)}
                >
                  <ProviderBadge provider={p.slug} className="h-7 w-7 text-xs" />
                  <span className="flex min-w-0 flex-1 flex-col">
                    <span className="text-sm font-medium text-foreground">{p.display_name}</span>
                    <span className="text-xs capitalize text-muted-foreground">{p.category}</span>
                  </span>
                </button>
              </li>
            ))}
            {results.length === 0 && <li className="py-3 text-center text-sm text-muted-foreground">{ui('connect_none')}</li>}
          </ul>
        )}
        <Button type="button" variant="outline" onClick={props.onSkip}>
          {ui('skip')}
        </Button>
      </div>
    </StepShell>
  )
}
