import { useEffect } from 'react'
import { Link } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card'
import { useBackend } from '@/stores/backend'
import { useGateway } from '@/stores/gateway'

/** Gateway page: check the vault backend, start and stop the local gateway. */
export function Gateway() {
  const backend = useBackend()
  const gateway = useGateway()
  const { load } = backend
  const { refresh } = gateway

  useEffect(() => {
    void load()
    void refresh()
  }, [load, refresh])

  const chosen = backend.options.find((b) => b.name === backend.current)
  const running = gateway.status?.running ?? false

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-foreground">Gateway</h1>
        <p className="text-sm text-muted-foreground mt-1">
          Agents reach your providers through the local gateway with a short-lived session token. The provider key never leaves the vault.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Vault backend</CardTitle>
          <CardDescription>Where Keylatch reads your provider keys from.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {backend.loading && <p role="status" className="text-sm text-muted-foreground">Loading…</p>}
          {!backend.loading && !backend.current && (
            <p className="text-sm text-muted-foreground">
              No backend is chosen yet. Pick one in <Link className="underline" to="/settings">Settings</Link> or run the setup again.
            </p>
          )}
          {backend.current && (
            <div className="flex items-center gap-3">
              <span className="text-sm font-medium text-foreground">{chosen?.display_name ?? backend.current}</span>
              <Button type="button" variant="outline" size="sm" disabled={backend.busy} onClick={() => void backend.runCheck()}>
                {backend.busy ? 'Checking…' : 'Check backend'}
              </Button>
            </div>
          )}
          {backend.check?.ok && (
            <p role="status" className="text-sm text-emerald-600">The backend opened and answered.</p>
          )}
          {backend.check && !backend.check.ok && (
            <p role="alert" className="whitespace-pre-wrap text-sm text-destructive">{backend.check.error ?? 'The backend did not answer.'}</p>
          )}
          {backend.error && <p role="alert" className="whitespace-pre-wrap text-sm text-destructive">{backend.error}</p>}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-3">
            <CardTitle className="text-base">Local gateway</CardTitle>
            {gateway.status && (
              <Badge variant={running ? 'success' : 'secondary'}>{running ? 'Running' : 'Stopped'}</Badge>
            )}
          </div>
          <CardDescription>
            {gateway.status ? <>Listens on <code className="font-mono">{gateway.status.address}</code></> : 'Reading the gateway status…'}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex items-center gap-3">
            {!running ? (
              <Button type="button" disabled={gateway.busy !== null || !gateway.status} onClick={() => void gateway.start()}>
                {gateway.busy === 'start' ? 'Starting…' : 'Start gateway'}
              </Button>
            ) : (
              <Button type="button" variant="outline" disabled={gateway.busy !== null} onClick={() => void gateway.stop()}>
                {gateway.busy === 'stop' ? 'Stopping…' : 'Stop gateway'}
              </Button>
            )}
            {running && (
              <Link className="text-sm underline" to="/tokens">
                Give an agent a token
              </Link>
            )}
          </div>
          {gateway.status && (
            <p className="text-xs text-muted-foreground">
              {gateway.status.active_tokens} active {gateway.status.active_tokens === 1 ? 'token' : 'tokens'}
            </p>
          )}
          {gateway.error && <p role="alert" className="whitespace-pre-wrap text-sm text-destructive">{gateway.error}</p>}
        </CardContent>
      </Card>
    </div>
  )
}
