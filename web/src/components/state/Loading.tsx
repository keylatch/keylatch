import { cn } from '@/lib/utils'

interface LoadingProps {
  /** What is loading, in words: "Loading connections". */
  label: string
  /** A single line next to the text instead of a centred block. */
  inline?: boolean
  className?: string
}

/** The loading state: a spinner and a visible, announced label. */
export function Loading({ label, inline = false, className }: LoadingProps) {
  return (
    <div
      role="status"
      aria-busy="true"
      className={cn(
        inline ? 'flex items-center gap-2 text-sm text-muted-foreground' : 'flex flex-col items-center justify-center gap-3 py-24 text-sm text-muted-foreground',
        className,
      )}
    >
      <div
        className={cn('animate-spin rounded-full border-border border-t-primary', inline ? 'h-4 w-4 border-2' : 'h-8 w-8 border-4')}
        aria-hidden="true"
      />
      <span>{label}…</span>
    </div>
  )
}
