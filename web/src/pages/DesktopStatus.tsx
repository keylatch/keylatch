import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Loading } from '@/components/state'
import {
  readSidecarStatus,
  retrySidecar,
  watchSidecarStatus,
  type SidecarStatus,
} from '@/lib/desktopShell'

const UNREADABLE: SidecarStatus = {
  state: 'failed',
  reason: 'Keylatch could not read the state of its daemon.',
}

/** What the window shows while the keylatch daemon starts, and why when it cannot. */
export function DesktopStatus() {
  const [status, setStatus] = useState<SidecarStatus>({ state: 'starting' })
  const [retryError, setRetryError] = useState(false)
  const heardEvent = useRef(false)
  const heading = useRef<HTMLHeadingElement>(null)

  useEffect(() => {
    let stop: (() => void) | undefined
    let ended = false
    // Listen first, then read: a change that arrives while the read is in flight wins over it.
    watchSidecarStatus((next) => {
      heardEvent.current = true
      setStatus(next)
    })
      .then((unlisten) => {
        if (ended) unlisten()
        else stop = unlisten
        return readSidecarStatus()
      })
      .then((current) => {
        if (!ended && !heardEvent.current) setStatus(current)
      })
      .catch(() => {
        if (!ended && !heardEvent.current) setStatus(UNREADABLE)
      })
    return () => {
      ended = true
      stop?.()
    }
  }, [])

  const failed = status.state === 'failed' || status.state === 'stopped'
  useEffect(() => {
    if (failed) heading.current?.focus()
  }, [failed])

  const retry = () => {
    setRetryError(false)
    retrySidecar().catch(() => setRetryError(true))
  }

  if (!failed) {
    const label =
      status.state === 'restarting'
        ? `Restarting the keylatch daemon${status.attempt ? `, attempt ${status.attempt}` : ''}`
        : status.state === 'running'
          ? 'Opening Keylatch'
          : 'Starting Keylatch'
    return (
      <main className="mx-auto flex min-h-screen max-w-md flex-col items-center justify-center gap-3 px-6 text-center">
        <h1 className="sr-only">Keylatch</h1>
        <Loading label={label} className="py-0" />
        {status.state === 'restarting' && status.reason && (
          <p className="text-sm text-muted-foreground">Last problem: {status.reason}</p>
        )}
      </main>
    )
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col items-center justify-center gap-4 px-6 text-center">
      <h1 ref={heading} tabIndex={-1} className="text-xl font-semibold text-foreground outline-none">
        {status.state === 'stopped' ? 'Keylatch has stopped' : 'Keylatch could not start'}
      </h1>
      <div role="alert" className="space-y-2">
        <p className="text-sm text-foreground">
          {status.reason ?? 'The keylatch daemon is not running.'}
        </p>
        <p className="text-sm text-muted-foreground">
          {status.state === 'stopped' ? (
            'Close Keylatch and open it again.'
          ) : (
            <>
              Try again to start the daemon. If it keeps failing, run <code className="font-mono">keylatch doctor</code> in a
              terminal.
            </>
          )}
        </p>
        {retryError && (
          <p className="text-sm text-destructive">
            Keylatch could not start the daemon again. Close the app and open it again.
          </p>
        )}
      </div>
      {status.state === 'failed' && (
        <Button type="button" onClick={retry}>
          Try again
        </Button>
      )}
    </main>
  )
}
