import { useCallback, useEffect, useState } from 'react'

export type RequestState<T> =
  | { status: 'loading' }
  | { status: 'error'; error: unknown }
  | { status: 'ready'; data: T }

/**
 * Runs one load on mount and again on `reload`, and reports it as loading, error or ready.
 * A reload keeps the last good data out of sight: it goes back to loading, so a failed
 * reload is an error and never the old data presented as current.
 */
export function useRequest<T>(load: (signal: AbortSignal) => Promise<T>): RequestState<T> & {
  reload: () => void
  setData: (data: T) => void
} {
  const [state, setState] = useState<RequestState<T>>({ status: 'loading' })
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) setState({ status: 'ready', data })
      })
      .catch((error: unknown) => {
        // Only this request's own cancellation is ignored; an abort from anywhere else is a failure.
        if (controller.signal.aborted) return
        setState({ status: 'error', error })
      })
    return () => controller.abort()
    // The caller passes a stable function; a new attempt is the only reason to run again.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [attempt])

  const reload = useCallback(() => {
    setState({ status: 'loading' })
    setAttempt((n) => n + 1)
  }, [])
  const setData = useCallback((data: T) => setState({ status: 'ready', data }), [])
  return { ...state, reload, setData }
}
