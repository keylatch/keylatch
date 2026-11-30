import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ConnectionCard } from '../components/ConnectionCard'
import { ReadinessPillWidget } from '../components/ReadinessPill'
import { ProviderWizard } from '../components/ProviderWizard'
import { Button } from '@/components/ui/button'
import type { Connection, Approval } from '../lib/types'
import { api } from '../lib/api'

/**
 * Dashboard — main screen.
 *
 * - Pending approvals banner (role="alert").
 * - ConnectionCard grid.
 * - No secret values rendered (canary-safe).
 */
export function Dashboard() {
  const navigate = useNavigate()
  const [connections, setConnections] = useState<Connection[]>([])
  const [approvals, setApprovals] = useState<Approval[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [wizardOpen, setWizardOpen] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    Promise.all([
      api.get<{ connections: Connection[] }>('/api/connections', { signal: controller.signal }),
      api.get<{ approvals: Approval[] }>('/api/approvals', { signal: controller.signal }),
    ])
      .then(([connData, approvalData]) => {
        setConnections(connData.connections ?? [])
        setApprovals(approvalData.approvals ?? [])
      })
      .catch((err: Error) => {
        if (controller.signal.aborted) return
        setError(err.message)
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => {
      controller.abort()
    }
  }, [])

  if (loading) {
    return (
      <div className="flex items-center justify-center py-24" aria-busy="true" aria-label="Loading dashboard">
        <div className="h-8 w-8 animate-spin rounded-full border-4 border-border border-t-primary" />
      </div>
    )
  }

  if (error) {
    return (
      <div
        role="alert"
        className="rounded-lg border border-destructive/20 bg-destructive/10 p-4 text-destructive"
      >
        {error}
      </div>
    )
  }

  return (
    <div className="space-y-8">
      <h1 className="text-2xl font-bold tracking-tight text-foreground mb-0">Dashboard</h1>

      {/* Readiness status pill — above-fold system health indicator */}
      <ReadinessPillWidget connections={connections} onNavigate={(to) => navigate(to)} />

      {/* Pending approvals banner */}
      {approvals.length > 0 && (
        <div
          role="alert"
          className="mt-8 flex items-center gap-3 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 dark:border-amber-800/50 dark:bg-amber-950/30"
        >
          <span className="text-sm font-medium text-amber-800 dark:text-amber-300">
            {approvals.length} pending approval{approvals.length > 1 ? 's' : ''} require attention
          </span>
          <Button
            variant="outline"
            size="sm"
            className="ml-auto shrink-0 bg-transparent border-amber-300 text-amber-700 hover:bg-amber-100 dark:border-amber-700 dark:text-amber-300 dark:hover:bg-amber-900/40"
            onClick={() => navigate('/approvals')}
          >
            Review
          </Button>
        </div>
      )}

      {/* Connections grid */}
      <section aria-label="Connections" className="space-y-3">
        <p className="text-base font-semibold text-foreground">Connections</p>
        {connections.length === 0 ? (
          <div className="space-y-3">
            <p className="text-sm text-muted-foreground">
              No connections yet. Add your first connection to get started.
            </p>
            <ConnectionCard isAddCard onSelect={() => setWizardOpen(true)} />
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {connections.map((c) => (
              <ConnectionCard key={c.name} connection={c} />
            ))}
            <ConnectionCard isAddCard onSelect={() => setWizardOpen(true)} />
          </div>
        )}
      </section>

      {wizardOpen && (
        <ProviderWizard
          onSuccess={async () => {
            setWizardOpen(false)
            const data = await api.get<{ connections: Connection[] }>('/api/connections')
            setConnections(data.connections ?? [])
          }}
          onClose={() => setWizardOpen(false)}
        />
      )}
    </div>
  )
}
