import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

interface EmptyStateProps {
  /** What is missing: "No connections yet". */
  title: string
  /** What to do about it. */
  description?: ReactNode
  /** A button or link that fixes it. */
  action?: ReactNode
  className?: string
}

/** The empty state: the call worked and there is nothing to list. */
export function EmptyState({ title, description, action, className }: EmptyStateProps) {
  return (
    <div className={cn('space-y-3 rounded-lg border border-dashed border-border px-6 py-8 text-center', className)}>
      <p className="text-sm font-medium text-foreground">{title}</p>
      {description && <p className="text-sm text-muted-foreground">{description}</p>}
      {action}
    </div>
  )
}
