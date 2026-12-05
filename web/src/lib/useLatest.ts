import { useCallback, useEffect, useMemo, useRef } from 'react'

/** One call tracked by `useLatest`. */
export interface Tracked {
  /** True while this is still the newest call and the component is still mounted. */
  current: () => boolean
  /** Marks the call finished. Safe to call more than once. */
  end: () => void
}

/**
 * Keeps out-of-order responses from winning. Each `begin()` supersedes the calls before it: a
 * response from a superseded call reports `current() === false` and must be dropped, so an old
 * answer can never replace a newer one. It also drops everything after unmount.
 *
 * `loading` is kept true while any call is in flight, not until the first one finishes.
 */
export function useLatest() {
  const generation = useRef(0)
  const pending = useRef(0)
  const mounted = useRef(true)

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  const begin = useCallback((setLoading?: (loading: boolean) => void): Tracked => {
    const id = ++generation.current
    pending.current++
    if (mounted.current) setLoading?.(true)
    let ended = false
    return {
      current: () => mounted.current && id === generation.current,
      end: () => {
        if (ended) return
        ended = true
        pending.current--
        if (mounted.current) setLoading?.(pending.current > 0)
      },
    }
  }, [])

  // Stable, so a callback that depends on it keeps its identity across renders.
  return useMemo(() => ({ begin }), [begin])
}
