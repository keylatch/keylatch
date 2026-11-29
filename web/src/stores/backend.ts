/**
 * backend store — the vault backends the server offers, the one in use, and a
 * live check of it. The list comes from the server, so a backend appears here
 * exactly when the build enables it.
 */

import { useState, useCallback } from 'react'
import { api } from '../lib/api'
import { errorMessage } from '../lib/errors'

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
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [list, cur] = await Promise.all([
        api.get<BackendOption[]>('/v1/backends'),
        api.get<{ backend: string }>('/api/backend'),
      ])
      setOptions(list ?? [])
      setCurrent(cur?.backend ?? '')
    } catch (err) {
      setError(errorMessage(err, 'Could not load the vault backends'))
    } finally {
      setLoading(false)
    }
  }, [])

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
        await api.put('/api/backend', { backend: name })
        setCurrent(name)
      } catch (err) {
        setError(errorMessage(err, 'Could not set up that backend'))
        setBusy(false)
        return false
      }
      setBusy(false)
      return runCheck()
    },
    [runCheck],
  )

  return { options, current, check, loading, busy, error, load, choose, runCheck }
}
