import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ConnectionCard } from '../components/ConnectionCard'
import { ReadinessPillWidget } from '../components/ReadinessPill'
import { ProviderWizard } from '../components/ProviderWizard'
import { Button } from '@/components/ui/button'
import type { Connection, Approval } from '../lib/types'
import { api } from '../lib/api'
import { useRequest } from '../lib/useRequest'
import { Loading, ErrorState, EmptyState } from '../components/state'

/**
 * Dashboard — main screen.
 *
 * - Pending approvals banner (role="alert").
 * - ConnectionCard grid.
 * - No secret values rendered (canary-safe).
 */
export function Dashboard() {
  const navigate = useNavigate()
  const [wizardOpen, setWizardOpen] = useState(false)
  const request = useRequest(async (signal) => {
    // GET /api/approvals answers with a bare array of every request, whatever its status.
    const [connData, entries] = await Promise.all([
      api.get<{ connections: Connection[] }>('/api/connections', { signal }),
      api.get<Approval[]>('/api/approvals', { signal }),
    ])
    return {
      connections: connData.connections ?? [],
      approvals: (entries ?? []).filter((entry) => entry.status === 'pending'),
    }
  })

  if (request.status === 'loading') {
    return (
      <div className="space-y-8">
        <h1 className="text-2xl font-bold tracking-tight text-foreground mb-0">Dashboard</h1>
        <Loading label="Loading the dashboard" />
      </div>
    )
  }

  if (request.status === 'error') {
    return (
      <div className="space-y-8">
        <h1 className="text-2xl font-bold tracking-tight text-foreground mb-0">Dashboard</h1>
        <ErrorState error={request.error} what="Could not load the dashboard" onRetry={request.reload} />
      </div>
    )
  }

  const { connections, approvals } = request.data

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
      <section aria-labelledby="dashboard-connections" className="space-y-3">
        <h2 id="dashboard-connections" className="text-base font-semibold text-foreground">Connections</h2>
        {connections.length === 0 ? (
          <div className="space-y-3">
            <EmptyState
              title="No connections yet"
              description="Add your first connection to get started."
            />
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
            request.reload()
          }}
          onClose={() => setWizardOpen(false)}
        />
      )}
    </div>
  )
}
