/**
 * tokens store — session tokens for agents. A token's secret exists in memory
 * only as `issued`, from the moment the server returns it until the person
 * dismisses it; the list never carries one.
 */

import { useState, useCallback } from 'react'
import { api } from '../lib/api'
import { errorMessage } from '../lib/errors'
import { useLatest } from '../lib/useLatest'

export interface TokenInfo {
  id: string
  accessor: string
  actor: string
  capabilities: string[]
  issued_at: string
  expires_at: string
  max_uses?: number
}

export interface IssueRequest {
  actor: string
  capabilities: string[]
  ttl_minutes: number
  max_uses: number
}

/** A freshly issued token, with the settings an agent needs. */
export interface IssuedToken extends TokenInfo {
  token: string
  env: Record<string, string>
}

export const MINTING_SCOPE_HINT =
  'This session cannot issue tokens. Open the browser UI with "keylatch ui --scope token-minting" and try again.'

export interface UseTokensReturn {
  tokens: TokenInfo[]
  capabilities: string[]
  issued: IssuedToken | null
  loading: boolean
  /** True once a load has finished, so a page can tell "not loaded yet" from "no tokens". */
  loaded: boolean
  /** The error the last load threw; null when it worked. Action errors are in `error`. */
  loadError: unknown
  /** True while waiting on the platform approval prompt. */
  issuing: boolean
  error: string | null
  refresh: () => Promise<void>
  issue: (req: IssueRequest) => Promise<boolean>
  revoke: (id: string) => Promise<boolean>
  dismissIssued: () => void
}

export function useTokens(): UseTokensReturn {
  const [tokens, setTokens] = useState<TokenInfo[]>([])
  const [capabilities, setCapabilities] = useState<string[]>([])
  const [issued, setIssued] = useState<IssuedToken | null>(null)
  const [loading, setLoading] = useState(false)
  const [issuing, setIssuing] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [loadError, setLoadError] = useState<unknown>(null)
  const latest = useLatest()

  const refresh = useCallback(async () => {
    const call = latest.begin(setLoading)
    setLoadError(null)
    try {
      const [list, caps] = await Promise.all([
        api.get<{ tokens: TokenInfo[] }>('/api/gateway/tokens'),
        api.get<{ capabilities: string[] }>('/api/gateway/capabilities'),
      ])
      if (!call.current()) return
      setTokens(list.tokens ?? [])
      setCapabilities(caps.capabilities ?? [])
    } catch (err) {
      if (!call.current()) return
      // A failed load leaves no lists behind: the page shows the error, never the last known tokens.
      setTokens([])
      setCapabilities([])
      setLoadError(err)
    } finally {
      if (call.current()) setLoaded(true)
      call.end()
    }
  }, [latest])

  const issue = useCallback(
    async (req: IssueRequest) => {
      setIssuing(true)
      setError(null)
      try {
        setIssued(await api.post<IssuedToken>('/api/gateway/tokens', req))
      } catch (err) {
        // The server answers 404 to a session that was not opened with token-minting scope.
        const notAllowed = (err as { status?: number } | null)?.status === 404
        setError(notAllowed ? MINTING_SCOPE_HINT : errorMessage(err, 'Could not issue the token'))
        return false
      } finally {
        setIssuing(false)
      }
      await refresh()
      return true
    },
    [refresh],
  )

  const revoke = useCallback(
    async (id: string) => {
      setError(null)
      try {
        await api.delete(`/api/gateway/tokens/${encodeURIComponent(id)}`)
      } catch (err) {
        setError(errorMessage(err, 'Could not revoke the token'))
        return false
      }
      setIssued((cur) => (cur?.id === id ? null : cur))
      await refresh()
      return true
    },
    [refresh],
  )

  const dismissIssued = useCallback(() => setIssued(null), [])

  return { tokens, capabilities, issued, loading, loaded, loadError, issuing, error, refresh, issue, revoke, dismissIssued }
}

/** Agent settings as shell exports. Values are single-quoted, so a token or URL cannot inject commands. */
export function shellSettings(env: Record<string, string>): string {
  return Object.entries(env)
    .map(([k, v]) => `export ${k}='${v.replace(/'/g, `'\\''`)}'`)
    .join('\n')
}

/** Agent settings for PowerShell. */
export function powershellSettings(env: Record<string, string>): string {
  return Object.entries(env)
    .map(([k, v]) => `$env:${k} = '${v.replace(/'/g, "''")}'`)
    .join('\n')
}
