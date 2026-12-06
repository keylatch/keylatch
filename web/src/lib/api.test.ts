import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError, PROOF_HEADER, PROOF_KEY, proofHeaders } from './api'

beforeEach(() => {
  document.cookie = 'kl_csrf=test-csrf'
})
afterEach(() => vi.unstubAllGlobals())

const failWith = (status: number, body = '') =>
  vi.stubGlobal('fetch', vi.fn(async () => new Response(body, { status })))

describe('api errors', () => {
  it.each([
    [401, 'unauthorized'],
    [403, 'forbidden'],
    [404, 'not-found'],
    [422, 'request'],
    [500, 'server'],
    [503, 'server'],
  ])('throws an ApiError of kind for status %s', async (status, kind) => {
    failWith(status, '{"error":"why"}')
    const err = await api.get('/api/x').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(err).toMatchObject({ status, kind, body: '{"error":"why"}' })
  })

  it('reports a request that got no answer as the network being unreachable', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')))
    const err = await api.get('/api/x').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(err).toMatchObject({ status: 0, kind: 'network' })
  })

  it('lets an aborted request through unchanged, so a caller can ignore it', async () => {
    const abort = Object.assign(new Error('aborted'), { name: 'AbortError' })
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(abort))
    await expect(api.get('/api/x')).rejects.toBe(abort)
  })

  it('refuses a write without a CSRF token and says to refresh', async () => {
    document.cookie = 'kl_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT'
    const fetchStub = vi.fn()
    vi.stubGlobal('fetch', fetchStub)
    await expect(api.post('/api/x', {})).rejects.toMatchObject({ kind: 'request' })
    expect(fetchStub).not.toHaveBeenCalled()
  })
})

describe('session proof', () => {
  afterEach(() => sessionStorage.clear())

  const sentHeaders = (stub: ReturnType<typeof vi.fn>, call = 0) =>
    (stub.mock.calls[call][1] as RequestInit).headers as Record<string, string>

  it('sends the proof the bootstrap page stored on reads and writes', async () => {
    sessionStorage.setItem(PROOF_KEY, 'p'.repeat(64))
    const stub = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response('{}', { status: 200 }))
    vi.stubGlobal('fetch', stub)

    await api.get('/api/status')
    await api.put('/api/settings', {})

    expect(sentHeaders(stub, 0)[PROOF_HEADER]).toBe('p'.repeat(64))
    expect(sentHeaders(stub, 1)[PROOF_HEADER]).toBe('p'.repeat(64))
    expect(stub.mock.calls.every(([url]) => !String(url).includes('p'.repeat(64)))).toBe(true)
  })

  it('reads the proof on every request, so it still works after a reload', async () => {
    const stub = vi.fn(async () => new Response('{}', { status: 200 }))
    vi.stubGlobal('fetch', stub)
    // A reload runs this module again; sessionStorage is what survives it.
    sessionStorage.setItem(PROOF_KEY, 'first')
    await api.get('/api/status')
    sessionStorage.setItem(PROOF_KEY, 'after-reload')
    await api.get('/api/status')

    expect(sentHeaders(stub, 0)[PROOF_HEADER]).toBe('first')
    expect(sentHeaders(stub, 1)[PROOF_HEADER]).toBe('after-reload')
  })

  it('sends no proof header from a tab Keylatch did not open', async () => {
    const stub = vi.fn(async () => new Response('{}', { status: 200 }))
    vi.stubGlobal('fetch', stub)
    await api.get('/api/status')
    expect(sentHeaders(stub)).not.toHaveProperty(PROOF_HEADER)
    expect(proofHeaders()).toEqual({})
  })
})
