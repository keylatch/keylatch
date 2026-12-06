import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card'
import { Loading, ErrorState, EmptyState } from '@/components/state'
import { useSession, canMintTokens } from '@/lib/session'
import { useTokens, MINTING_SCOPE_HINT, shellSettings, powershellSettings, type IssuedToken } from '@/stores/tokens'

const LIFETIMES = [
  { minutes: 10, label: '10 minutes' },
  { minutes: 30, label: '30 minutes' },
  { minutes: 60, label: '1 hour' },
]

/** Copies text to the clipboard and says so. Unlike SafeCopyButton it may copy a session token: the person asked for it. */
function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false)
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)
  useEffect(() => () => { if (timer.current) clearTimeout(timer.current) }, [])

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      if (timer.current) clearTimeout(timer.current)
      timer.current = setTimeout(() => setCopied(false), 1500)
    } catch {
      setCopied(false)
    }
  }

  return (
    <Button type="button" variant="outline" size="sm" onClick={() => void copy()}>
      {copied ? 'Copied' : label}
    </Button>
  )
}

function IssuedPanel({ issued, onDismiss }: { issued: IssuedToken; onDismiss: () => void }) {
  return (
    <Card role="region" aria-label="New session token">
      <CardHeader>
        <CardTitle className="text-base">Token for {issued.actor}</CardTitle>
        <CardDescription>
          This is the only time the token is shown. Copy the settings into the agent's environment, then close this panel.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <pre className="overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap break-all" data-testid="agent-settings">
          {shellSettings(issued.env)}
        </pre>
        <div className="flex flex-wrap gap-2">
          <CopyButton text={shellSettings(issued.env)} label="Copy settings (shell)" />
          <CopyButton text={powershellSettings(issued.env)} label="Copy settings (PowerShell)" />
          <CopyButton text={issued.token} label="Copy token only" />
          <Button type="button" size="sm" onClick={onDismiss}>
            I have copied it
          </Button>
        </div>
      </CardContent>
    </Card>
  )
}

/** Tokens page: issue and revoke the session tokens agents use. */
export function Tokens() {
  const store = useTokens()
  const canMint = canMintTokens(useSession())
  const { refresh } = store
  const [actor, setActor] = useState('')
  const [picked, setPicked] = useState<string[]>([])
  const [minutes, setMinutes] = useState(30)
  const [maxUses, setMaxUses] = useState(0)

  useEffect(() => {
    void refresh()
  }, [refresh])

  const toggle = (cap: string) =>
    setPicked((cur) => (cur.includes(cap) ? cur.filter((c) => c !== cap) : [...cur, cap]))

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    const ok = await store.issue({ actor: actor.trim(), capabilities: picked, ttl_minutes: minutes, max_uses: maxUses })
    if (ok) {
      setActor('')
      setPicked([])
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-foreground">Session tokens</h1>
        <p className="text-sm text-muted-foreground mt-1">
          Give an agent a short-lived token that works only through the gateway. Issuing one needs your approval on this device.
        </p>
        {!canMint && (
          <p className="text-sm text-muted-foreground mt-1" role="status">{MINTING_SCOPE_HINT}</p>
        )}
      </div>

      {store.issued && <IssuedPanel issued={store.issued} onDismiss={store.dismissIssued} />}

      {!store.loaded && store.loadError === null && <Loading label="Loading tokens" />}

      {store.loadError !== null && (
        <ErrorState error={store.loadError} what="Could not load the tokens" onRetry={() => void refresh()} />
      )}

      {store.loaded && store.loadError === null && (
        <>
          {canMint && <Card>
            <CardHeader>
              <CardTitle className="text-base">New token</CardTitle>
            </CardHeader>
            <CardContent>
              <form className="space-y-4" onSubmit={(e) => void submit(e)}>
                <div className="space-y-1.5">
                  <Label htmlFor="token-actor">Agent name</Label>
                  <Input id="token-actor" value={actor} onChange={(e) => setActor(e.target.value)} placeholder="claude-code" autoComplete="off" />
                </div>

                <fieldset className="space-y-1.5">
                  <legend className="text-sm font-medium text-foreground">Allowed actions</legend>
                  {store.capabilities.length === 0 ? (
                    <p className="text-sm text-muted-foreground">
                      No provider is connected yet. <Link className="underline" to="/connections">Connect one</Link> first.
                    </p>
                  ) : (
                    store.capabilities.map((cap) => (
                      <label key={cap} className="flex items-center gap-2 text-sm">
                        <input type="checkbox" checked={picked.includes(cap)} onChange={() => toggle(cap)} />
                        <code className="font-mono">{cap}</code>
                      </label>
                    ))
                  )}
                </fieldset>

                <div className="flex gap-6">
                  <div className="space-y-1.5">
                    <Label htmlFor="token-ttl">Lifetime</Label>
                    <select
                      id="token-ttl"
                      className="h-9 rounded-md border border-border bg-background px-2 text-sm"
                      value={minutes}
                      onChange={(e) => setMinutes(Number(e.target.value))}
                    >
                      {LIFETIMES.map((l) => (
                        <option key={l.minutes} value={l.minutes}>{l.label}</option>
                      ))}
                    </select>
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="token-uses">Maximum uses (0 for no limit)</Label>
                    <Input id="token-uses" type="number" min={0} className="w-28" value={maxUses} onChange={(e) => setMaxUses(Math.max(0, Number(e.target.value) || 0))} />
                  </div>
                </div>

                <Button type="submit" disabled={store.issuing || !actor.trim() || picked.length === 0}>
                  {store.issuing ? 'Waiting for your approval…' : 'Issue token'}
                </Button>
                {store.issuing && (
                  <p role="status" className="text-sm text-muted-foreground">
                    Approve the request in the system prompt on this device.
                  </p>
                )}
                {store.error && <p role="alert" className="text-sm text-destructive">{store.error}</p>}
              </form>
            </CardContent>
          </Card>}

          <Card>
            <CardHeader>
              <CardTitle className="text-base">Active tokens</CardTitle>
              <CardDescription>Revoking a token stops it at once.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {!canMint && store.error && <p role="alert" className="text-sm text-destructive">{store.error}</p>}
              {store.tokens.length === 0 ? (
                <EmptyState title="No active tokens" description="Tokens you issue appear here until they expire or you revoke them." />
              ) : (
                <ul className="divide-y divide-border">
                  {store.tokens.map((t) => (
                    <li key={t.id} className="flex items-center justify-between gap-4 py-2">
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-foreground">{t.actor}</p>
                        <p className="truncate text-xs text-muted-foreground">
                          {t.capabilities.join(', ')} · expires {new Date(t.expires_at).toLocaleString()}
                        </p>
                      </div>
                      <Button type="button" variant="outline" size="sm" aria-label={`Revoke token for ${t.actor}`} onClick={() => void store.revoke(t.id)}>
                        Revoke
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>

        </>
      )}
    </div>
  )
}
