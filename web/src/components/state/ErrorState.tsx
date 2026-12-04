import { Button } from '@/components/ui/button'
import { classifyError } from '@/lib/errors'
import { cn } from '@/lib/utils'

interface ErrorStateProps {
  /** The error a call threw. */
  error: unknown
  /** What failed, as a sentence start: "Could not load the connections". */
  what?: string
  /** Called by the Retry button. Omit it where trying again cannot help. */
  onRetry?: () => void
  /** A smaller block for use inside a card. */
  compact?: boolean
  className?: string
}

/**
 * The error state. It says what failed, why in plain words for the kind of failure
 * (signed out, not allowed, the daemon failed, cannot reach keylatch) and offers Retry
 * only when trying again can help. It never stands in for the data that did not load.
 */
export function ErrorState({ error, what, onRetry, compact = false, className }: ErrorStateProps) {
  const info = classifyError(error)
  const showRetry = onRetry !== undefined && info.retryable
  return (
    <div
      role="alert"
      data-error-kind={info.kind}
      className={cn(
        'rounded-lg border border-destructive/30 bg-destructive/10',
        compact ? 'space-y-2 p-3' : 'space-y-3 p-4',
        className,
      )}
    >
      <div className="space-y-1">
        <p className="text-sm font-semibold text-foreground">{what ? `${what}. ${info.title}` : info.title}</p>
        <p className="text-sm text-foreground">{info.message}</p>
        {info.detail && info.detail !== info.message && (
          <p className="whitespace-pre-wrap text-xs text-muted-foreground">{info.detail}</p>
        )}
      </div>
      {showRetry && (
        <Button type="button" variant="outline" size="sm" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  )
}
