/**
 * gateway store — whether the local gateway runs, and starting and stopping it.
 * The status is value-free: an address, a process id and a token count.
 */

import { useState, useCallback } from 'react'
import { api } from '../lib/api'
import { errorMessage } from '../lib/errors'
import { useLatest } from '../lib/useLatest'

export interface GatewayStatus {
  running: boolean
  pid?: number
  address: string
  /** Where an agent on this machine reaches the gateway. */
  url: string
  active_tokens: number
}

export interface UseGatewayReturn {
  status: GatewayStatus | null
  /** True once the first status read has finished, whether or not it worked. */
  loaded: boolean
  /** The error the last status read threw; null when it worked. */
  loadError: unknown
  /** The action in flight, so a page can disable both buttons while one runs. */
  busy: 'start' | 'stop' | null
  error: string | null
  refresh: () => Promise<void>
  start: () => Promise<boolean>
  stop: () => Promise<boolean>
}

export function useGateway(): UseGatewayReturn {
  const [status, setStatus] = useState<GatewayStatus | null>(null)
  const [busy, setBusy] = useState<'start' | 'stop' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [loadError, setLoadError] = useState<unknown>(null)
  const latest = useLatest()

  const refresh = useCallback(async () => {
    const call = latest.begin()
    setLoadError(null)
    try {
      const next = await api.get<GatewayStatus>('/api/gateway')
      if (!call.current()) return
      setStatus(next)
      setError(null)
    } catch (err) {
      if (!call.current()) return
      setStatus(null)
      setError(errorMessage(err, 'Could not read the gateway status'))
      setLoadError(err)
    } finally {
      if (call.current()) setLoaded(true)
      call.end()
    }
  }, [latest])

  const act = useCallback(async (action: 'start' | 'stop') => {
    // Starting or stopping supersedes a status read that is still in flight.
    const call = latest.begin()
    setBusy(action)
    setError(null)
    try {
      const next = await api.post<GatewayStatus>(`/api/gateway/${action}`, {})
      if (call.current()) setStatus(next)
      return true
    } catch (err) {
      if (call.current()) setError(errorMessage(err, `Could not ${action} the gateway`))
      return false
    } finally {
      call.end()
      setBusy(null)
    }
  }, [latest])

  const start = useCallback(() => act('start'), [act])
  const stop = useCallback(() => act('stop'), [act])

  return { status, loaded, loadError, busy, error, refresh, start, stop }
}
