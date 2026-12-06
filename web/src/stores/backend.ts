/**
 * backend store — the vault backends the server offers, the one in use, and a
 * live check of it. The list comes from the server, so a backend appears here
 * exactly when the build enables it.
 */

import { useState, useCallback } from 'react'
import { api } from '../lib/api'
import { errorMessage } from '../lib/errors'
import { useLatest } from '../lib/useLatest'

export interface BackendOption {
  name: string
  display_name: string
  available: boolean
  install_hint?: string
}

export interface BackendCheck {
  ok: boolean
  backend: string
  error?: string
}

export interface UseBackendReturn {
  options: BackendOption[]
  /** The configured backend name; empty until one is chosen. */
  current: string
  check: BackendCheck | null
  loading: boolean
  /** True once a load has finished, so a page can tell "not loaded yet" from "no backend". */
  loaded: boolean
  /** The error the last load threw; null when it worked. */
  loadError: unknown
  busy: boolean
  error: string | null
  load: () => Promise<void>
  /** Prepare and select a backend, then check it. Resolves true when the check passed. */
  choose: (name: string) => Promise<boolean>
  runCheck: () => Promise<boolean>
}

export function useBackend(): UseBackendReturn {
  const [options, setOptions] = useState<BackendOption[]>([])
  const [current, setCurrent] = useState('')
  const [check, setCheck] = useState<BackendCheck | null>(null)
  const [loading, setLoading] = useState(false)
  const [loaded, setLoaded] = useState(false)
  const [loadError, setLoadError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const latest = useLatest()

  const load = useCallback(async () => {
    const call = latest.begin(setLoading)
    setError(null)
    setLoadError(null)
    try {
      const [list, cur] = await Promise.all([
        api.get<BackendOption[]>('/v1/backends'),
        api.get<{ backend: string }>('/api/backend'),
      ])
      if (!call.current()) return
      setOptions(list ?? [])
      setCurrent(cur?.backend ?? '')
    } catch (err) {
      if (!call.current()) return
      setOptions([])
      setCurrent('')
      setError(errorMessage(err, 'Could not load the vault backends'))
      setLoadError(err)
    } finally {
      if (call.current()) setLoaded(true)
      call.end()
    }
  }, [latest])

  const runCheck = useCallback(async () => {
    setBusy(true)
    setError(null)
    try {
      const result = await api.post<BackendCheck>('/api/backend/check', {})
      setCheck(result)
      return result.ok
    } catch (err) {
      setError(errorMessage(err, 'The backend check failed'))
      return false
    } finally {
      setBusy(false)
    }
  }, [])

  const choose = useCallback(
    async (name: string) => {
      setBusy(true)
      setError(null)
      setCheck(null)
      try {
        // Replacing a configured backend must name it; the server then asks for approval at the system prompt.
        await api.put('/api/backend', current && current !== name ? { backend: name, replace: current } : { backend: name })
        setCurrent(name)
      } catch (err) {
        setError(errorMessage(err, 'Could not set up that backend'))
        setBusy(false)
        return false
      }
      setBusy(false)
      return runCheck()
    },
    [current, runCheck],
  )

  return { options, current, check, loading, loaded, loadError, busy, error, load, choose, runCheck }
}
