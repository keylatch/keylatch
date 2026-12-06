import { ProviderCard } from './ProviderCard'
import { EmptyState } from './state'
import type { ProviderConnection } from '../stores/connections'

interface ProviderListProps {
  connections: ProviderConnection[]
  onAddProvider?: () => void
  onEditProvider?: (name: string) => void
  onDeleteProvider?: (name: string) => void
}

/**
 * ProviderList — displays all wired provider connections as a vertical card list.
 *
 * - Maps connections[] to ProviderCard components.
 * - "Add Provider" button at the top that triggers onAddProvider.
 * - No connection is "selected" — all wired providers are active simultaneously.
 * - Cards are rendered in the order returned by the API (last-modified descending).
 * - No <select> element — replaces the legacy single-provider selector.
 */
export function ProviderList({
  connections,
  onAddProvider: _onAddProvider,
  onEditProvider,
  onDeleteProvider,
}: ProviderListProps) {
  return (
    <div className="flex flex-col gap-4">
      {connections.length === 0 ? (
        <EmptyState
          title="No providers connected yet"
          description={<>Click <strong>+ Add Provider</strong> to wire your first credential source.</>}
        />
      ) : (
        <div className="flex flex-col gap-3" role="list" aria-label="Connected providers">
          {connections.map((conn) => (
            <div key={conn.id} role="listitem">
              <ProviderCard
                connection={conn}
                onEdit={onEditProvider ? () => onEditProvider(conn.name) : undefined}
                onDelete={onDeleteProvider}
              />
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
