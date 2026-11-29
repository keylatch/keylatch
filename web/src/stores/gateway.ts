/**
 * gateway store — whether the local gateway runs, and starting and stopping it.
 * The status is value-free: an address, a process id and a token count.
 */

import { useState, useCallback } from 'react'
import { api } from '../lib/api'
import { errorMessage } from '../lib/errors'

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

  const refresh = useCallback(async () => {
    try {
      setStatus(await api.get<GatewayStatus>('/api/gateway'))
      setError(null)
    } catch (err) {
      setError(errorMessage(err, 'Could not read the gateway status'))
    }
  }, [])

  const act = useCallback(async (action: 'start' | 'stop') => {
    setBusy(action)
    setError(null)
    try {
      setStatus(await api.post<GatewayStatus>(`/api/gateway/${action}`, {}))
      return true
    } catch (err) {
      setError(errorMessage(err, `Could not ${action} the gateway`))
      return false
    } finally {
      setBusy(null)
    }
  }, [])

  const start = useCallback(() => act('start'), [act])
  const stop = useCallback(() => act('stop'), [act])

  return { status, busy, error, refresh, start, stop }
}
