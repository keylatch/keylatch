import { renderHook, act } from '@testing-library/react'
import { useBackend } from './backend'

vi.mock('../lib/api', () => ({
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}))

import { api } from '../lib/api'

const mockApi = api as unknown as Record<'get' | 'post' | 'put', ReturnType<typeof vi.fn>>
const apiError = (status: number, body: string) => Object.assign(new Error(`API ${status}: ${body}`), { status, body })

const offered = [
  { name: 'file', display_name: 'Local File (encrypted)', available: true },
  { name: 'op', display_name: '1Password CLI', available: false, install_hint: 'Install: brew install 1password-cli' },
]

beforeEach(() => vi.resetAllMocks())

describe('useBackend', () => {
  it('lists the backends the server offers and the one in use', async () => {
    mockApi.get.mockImplementation(async (path: string) => (path === '/v1/backends' ? offered : { backend: 'file' }))
    const { result } = renderHook(() => useBackend())

    await act(() => result.current.load())

    expect(result.current.options.map((b) => b.name)).toEqual(['file', 'op'])
    expect(result.current.current).toBe('file')
    expect(result.current.error).toBeNull()
  })

  it('reports a failed load without inventing a backend', async () => {
    mockApi.get.mockRejectedValue(apiError(500, '{"error":"config unreadable"}'))
    const { result } = renderHook(() => useBackend())

    await act(() => result.current.load())

    expect(result.current.options).toEqual([])
    expect(result.current.error).toBe('config unreadable')
  })

  it('chooses a backend and checks it', async () => {
    mockApi.put.mockResolvedValue({ ok: true, backend: 'file' })
    mockApi.post.mockResolvedValue({ ok: true, backend: 'file' })
    const { result } = renderHook(() => useBackend())

    let ok = false
    await act(async () => {
      ok = await result.current.choose('file')
    })

    expect(ok).toBe(true)
    expect(mockApi.put).toHaveBeenCalledWith('/api/backend', { backend: 'file' })
    expect(mockApi.post).toHaveBeenCalledWith('/api/backend/check', {})
    expect(result.current.current).toBe('file')
    expect(result.current.check).toEqual({ ok: true, backend: 'file' })
  })

  it('names the configured backend when it replaces it', async () => {
    mockApi.get.mockImplementation(async (path: string) => (path === '/v1/backends' ? offered : { backend: 'file' }))
    mockApi.put.mockResolvedValue({ ok: true, backend: 'op' })
    mockApi.post.mockResolvedValue({ ok: true, backend: 'op' })
    const { result } = renderHook(() => useBackend())
    await act(() => result.current.load())

    await act(async () => {
      await result.current.choose('file')
    })
    expect(mockApi.put).toHaveBeenLastCalledWith('/api/backend', { backend: 'file' })

    await act(async () => {
      await result.current.choose('op')
    })
    expect(mockApi.put).toHaveBeenLastCalledWith('/api/backend', { backend: 'op', replace: 'file' })
    expect(result.current.current).toBe('op')
  })

  it('keeps the configured backend when the server refuses to replace it', async () => {
    mockApi.get.mockImplementation(async (path: string) => (path === '/v1/backends' ? offered : { backend: 'file' }))
    mockApi.put.mockRejectedValue(apiError(403, '{"error":"presence: denied"}'))
    const { result } = renderHook(() => useBackend())
    await act(() => result.current.load())

    let ok = true
    await act(async () => {
      ok = await result.current.choose('op')
    })

    expect(ok).toBe(false)
    expect(result.current.current).toBe('file')
    expect(result.current.error).toBe('presence: denied')
    expect(mockApi.post).not.toHaveBeenCalled()
  })

  it('stops at the server refusing a backend and does not check it', async () => {
    mockApi.put.mockRejectedValue(apiError(422, '{"error":"backend not supported"}'))
    const { result } = renderHook(() => useBackend())

    let ok = true
    await act(async () => {
      ok = await result.current.choose('doppler')
    })

    expect(ok).toBe(false)
    expect(result.current.error).toBe('backend not supported')
    expect(result.current.current).toBe('')
    expect(mockApi.post).not.toHaveBeenCalled()
  })

  it('keeps a failing check visible with its reason', async () => {
    mockApi.post.mockResolvedValue({ ok: false, backend: 'op', error: 'vault is locked' })
    const { result } = renderHook(() => useBackend())

    let ok = true
    await act(async () => {
      ok = await result.current.runCheck()
    })

    expect(ok).toBe(false)
    expect(result.current.check?.error).toBe('vault is locked')
  })
})
