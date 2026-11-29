import { renderHook, act } from '@testing-library/react'
import { useTokens, shellSettings, powershellSettings, MINTING_SCOPE_HINT } from './tokens'

vi.mock('../lib/api', () => ({
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}))

import { api } from '../lib/api'

const mockApi = api as unknown as Record<'get' | 'post' | 'delete', ReturnType<typeof vi.fn>>
const apiError = (status: number, body: string) => Object.assign(new Error(`API ${status}: ${body}`), { status, body })

const SECRET = 'header.payload-CANARY-session-token.signature'
const info = {
  id: 'tok-1',
  accessor: 'acc-1',
  actor: 'claude-code',
  capabilities: ['openrouter.chat.completion'],
  issued_at: '2026-11-29T10:00:00Z',
  expires_at: '2026-11-29T10:30:00Z',
}
const request = { actor: 'claude-code', capabilities: ['openrouter.chat.completion'], ttl_minutes: 30, max_uses: 0 }

function serve(tokens: unknown[]) {
  mockApi.get.mockImplementation(async (path: string) =>
    path.endsWith('/capabilities') ? { capabilities: ['openrouter.chat.completion'] } : { tokens },
  )
}

beforeEach(() => vi.resetAllMocks())

describe('useTokens', () => {
  it('loads the tokens and what they may be allowed to do', async () => {
    serve([info])
    const { result } = renderHook(() => useTokens())

    await act(() => result.current.refresh())

    expect(result.current.tokens).toEqual([info])
    expect(result.current.capabilities).toEqual(['openrouter.chat.completion'])
  })

  it('holds the secret only as the issued token, never in the list', async () => {
    serve([info])
    mockApi.post.mockResolvedValue({ ...info, token: SECRET, env: { KEYLATCH_GATEWAY_TOKEN: SECRET } })
    const { result } = renderHook(() => useTokens())

    let ok = false
    await act(async () => {
      ok = await result.current.issue(request)
    })

    expect(ok).toBe(true)
    expect(mockApi.post).toHaveBeenCalledWith('/api/gateway/tokens', request)
    expect(result.current.issued?.token).toBe(SECRET)
    expect(JSON.stringify(result.current.tokens)).not.toContain(SECRET)

    act(() => result.current.dismissIssued())
    expect(result.current.issued).toBeNull()
  })

  it('shows the refusal when the person does not approve', async () => {
    mockApi.post.mockRejectedValue(apiError(403, '{"error":"gateway.token.create was not approved"}'))
    const { result } = renderHook(() => useTokens())

    let ok = true
    await act(async () => {
      ok = await result.current.issue(request)
    })

    expect(ok).toBe(false)
    expect(result.current.error).toBe('gateway.token.create was not approved')
    expect(result.current.issued).toBeNull()
    expect(result.current.issuing).toBe(false)
  })

  it('explains how to open a session that may issue tokens when the server answers 404', async () => {
    mockApi.post.mockRejectedValue(apiError(404, '404 page not found\n'))
    const { result } = renderHook(() => useTokens())

    await act(async () => {
      await result.current.issue(request)
    })

    expect(result.current.error).toBe(MINTING_SCOPE_HINT)
    expect(result.current.error).toContain('--scope token-minting')
  })

  it('revokes a token and drops its secret from view', async () => {
    serve([info])
    mockApi.post.mockResolvedValue({ ...info, token: SECRET, env: {} })
    mockApi.delete.mockResolvedValue(undefined)
    const { result } = renderHook(() => useTokens())
    await act(async () => {
      await result.current.issue(request)
    })

    serve([])
    await act(async () => {
      await result.current.revoke('tok-1')
    })

    expect(mockApi.delete).toHaveBeenCalledWith('/api/gateway/tokens/tok-1')
    expect(result.current.issued).toBeNull()
    expect(result.current.tokens).toEqual([])
  })
})

describe('agent settings', () => {
  const env = { KEYLATCH_GATEWAY_URL: 'http://127.0.0.1:7878', KEYLATCH_GATEWAY_TOKEN: SECRET }

  it('exports for a POSIX shell', () => {
    expect(shellSettings(env)).toBe(
      `export KEYLATCH_GATEWAY_URL='http://127.0.0.1:7878'\nexport KEYLATCH_GATEWAY_TOKEN='${SECRET}'`,
    )
  })

  it('quotes a value so it cannot end the string', () => {
    expect(shellSettings({ X: "a'; rm -rf ~ #" })).toBe(`export X='a'\\''; rm -rf ~ #'`)
    expect(powershellSettings({ X: "a'; Remove-Item #" })).toBe(`$env:X = 'a''; Remove-Item #'`)
  })
})
