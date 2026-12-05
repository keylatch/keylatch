import { useEffect } from 'react'
import { Link } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card'
import { Loading, ErrorState, EmptyState } from '@/components/state'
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
          {(backend.loading || !backend.loaded) && <Loading label="Loading the backend" inline />}
          {backend.loaded && !backend.loading && backend.loadError !== null && (
            <ErrorState error={backend.loadError} what="Could not read the vault backend" onRetry={() => void backend.load()} compact />
          )}
          {backend.loaded && !backend.loading && backend.loadError === null && !backend.current && (
            <EmptyState
              title="No backend is chosen yet"
              description={<>Pick one in <Link className="underline" to="/settings">Settings</Link> or run the setup again.</>}
            />
          )}
          {backend.current && backend.loadError === null && (
            <div className="flex items-center gap-3">
              <span className="text-sm font-medium text-foreground">{chosen?.display_name ?? backend.current}</span>
              <Button type="button" variant="outline" size="sm" disabled={backend.busy} onClick={() => void backend.runCheck()}>
                {backend.busy ? 'Checking…' : 'Check backend'}
              </Button>
            </div>
          )}
          {backend.check?.ok && (
            <p role="status" className="text-sm text-emerald-700 dark:text-emerald-400">The backend opened and answered.</p>
          )}
          {backend.check && !backend.check.ok && (
            <p role="alert" className="whitespace-pre-wrap text-sm text-destructive">{backend.check.error ?? 'The backend did not answer.'}</p>
          )}
          {backend.error && backend.loadError === null && <p role="alert" className="whitespace-pre-wrap text-sm text-destructive">{backend.error}</p>}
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
            {gateway.status ? <>Listens on <code className="font-mono">{gateway.status.address}</code></> : gateway.loadError !== null ? 'The gateway status is not available.' : 'Reading the gateway status…'}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {gateway.status && (
            <div className="flex items-center gap-3">
              {!running ? (
                <Button type="button" disabled={gateway.busy !== null} onClick={() => void gateway.start()}>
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
          )}
          {gateway.status && (
            <p className="text-xs text-muted-foreground">
              {gateway.status.active_tokens} active {gateway.status.active_tokens === 1 ? 'token' : 'tokens'}
            </p>
          )}
          {gateway.loadError !== null && (
            <ErrorState error={gateway.loadError} what="Could not read the gateway status" onRetry={() => void gateway.refresh()} compact />
          )}
          {gateway.error && gateway.loadError === null && <p role="alert" className="whitespace-pre-wrap text-sm text-destructive">{gateway.error}</p>}
        </CardContent>
      </Card>
    </div>
  )
}
