import { renderHook, act } from '@testing-library/react'
import { useGateway } from './gateway'

vi.mock('../lib/api', () => ({
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}))

import { api } from '../lib/api'

const mockApi = api as unknown as Record<'get' | 'post', ReturnType<typeof vi.fn>>
const apiError = (status: number, body: string) => Object.assign(new Error(`API ${status}: ${body}`), { status, body })

const stopped = { running: false, address: '127.0.0.1:7878', url: 'http://127.0.0.1:7878', active_tokens: 0 }
const running = { ...stopped, running: true, pid: 4242 }

beforeEach(() => vi.resetAllMocks())

describe('useGateway', () => {
  it('reads the status', async () => {
    mockApi.get.mockResolvedValue(stopped)
    const { result } = renderHook(() => useGateway())

    await act(() => result.current.refresh())

    expect(mockApi.get).toHaveBeenCalledWith('/api/gateway')
    expect(result.current.status).toEqual(stopped)
  })

  it('starts the gateway and shows it running', async () => {
    mockApi.post.mockResolvedValue(running)
    const { result } = renderHook(() => useGateway())

    let ok = false
    await act(async () => {
      ok = await result.current.start()
    })

    expect(ok).toBe(true)
    expect(mockApi.post).toHaveBeenCalledWith('/api/gateway/start', {})
    expect(result.current.status?.running).toBe(true)
    expect(result.current.busy).toBeNull()
  })

  it('shows why a start failed', async () => {
    mockApi.post.mockRejectedValue(apiError(500, '{"error":"the gateway stopped while starting: the backend is locked"}'))
    const { result } = renderHook(() => useGateway())

    let ok = true
    await act(async () => {
      ok = await result.current.start()
    })

    expect(ok).toBe(false)
    expect(result.current.error).toBe('the gateway stopped while starting: the backend is locked')
    expect(result.current.busy).toBeNull()
  })

  it('stops the gateway', async () => {
    mockApi.post.mockResolvedValue(stopped)
    const { result } = renderHook(() => useGateway())

    await act(async () => {
      await result.current.stop()
    })

    expect(mockApi.post).toHaveBeenCalledWith('/api/gateway/stop', {})
    expect(result.current.status?.running).toBe(false)
  })

  it('marks the action in flight', async () => {
    let finish: (v: unknown) => void = () => {}
    mockApi.post.mockReturnValue(new Promise((r) => (finish = r)))
    const { result } = renderHook(() => useGateway())

    let pending: Promise<boolean> = Promise.resolve(false)
    act(() => {
      pending = result.current.start()
    })
    expect(result.current.busy).toBe('start')

    await act(async () => {
      finish(running)
      await pending
    })
    expect(result.current.busy).toBeNull()
  })
})
