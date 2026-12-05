import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError } from './api'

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
