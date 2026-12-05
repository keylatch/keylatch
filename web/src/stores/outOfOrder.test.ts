import { renderHook, act, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../lib/api', () => ({
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}))

import { api } from '../lib/api'
import { useBackend } from './backend'
import { useConnections } from './connections'
import { useGateway } from './gateway'
import { useTokens } from './tokens'

const get = vi.mocked(api.get)

/** A promise the test settles by hand, so responses can arrive in any order. */
function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (error: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

beforeEach(() => vi.resetAllMocks())

describe('a slow earlier response does not replace a newer one', () => {
  it('connections', async () => {
    const first = deferred<unknown>()
    const second = deferred<unknown>()
    get.mockReturnValueOnce(first.promise as never).mockReturnValueOnce(second.promise as never)
    const { result } = renderHook(() => useConnections())

    let one!: Promise<void>
    let two!: Promise<void>
    act(() => {
      one = result.current.refresh()
      two = result.current.refresh()
    })
    expect(result.current.loading).toBe(true)

    await act(async () => {
      second.resolve({ connections: [{ id: 'new', name: 'new' }] })
      await two
    })
    // The newer call is done, the older is still pending: loading stays correct for what remains.
    expect(result.current.connections.map((c) => c.id)).toEqual(['new'])
    expect(result.current.loading).toBe(true)

    await act(async () => {
      first.resolve({ connections: [{ id: 'old', name: 'old' }] })
      await one
    })
    expect(result.current.connections.map((c) => c.id)).toEqual(['new'])
    expect(result.current.loading).toBe(false)
  })

  it('connections: an old failure does not turn a newer success into an error', async () => {
    const first = deferred<unknown>()
    get.mockReturnValueOnce(first.promise as never).mockResolvedValueOnce({ connections: [{ id: 'new' }] } as never)
    const { result } = renderHook(() => useConnections())
    let one!: Promise<void>
    act(() => {
      one = result.current.refresh()
    })
    await act(() => result.current.refresh())
    await act(async () => {
      first.reject(new Error('late failure'))
      await one
    })
    expect(result.current.error).toBeNull()
    expect(result.current.loadError).toBeNull()
    expect(result.current.connections).toHaveLength(1)
  })

  it('tokens', async () => {
    const slow = [deferred<unknown>(), deferred<unknown>()]
    const fast = [deferred<unknown>(), deferred<unknown>()]
    get
      .mockReturnValueOnce(slow[0].promise as never)
      .mockReturnValueOnce(slow[1].promise as never)
      .mockReturnValueOnce(fast[0].promise as never)
      .mockReturnValueOnce(fast[1].promise as never)
    const { result } = renderHook(() => useTokens())
    let one!: Promise<void>
    let two!: Promise<void>
    act(() => {
      one = result.current.refresh()
      two = result.current.refresh()
    })
    await act(async () => {
      fast[0].resolve({ tokens: [{ id: 'new' }] })
      fast[1].resolve({ capabilities: ['new.cap'] })
      await two
    })
    await act(async () => {
      slow[0].resolve({ tokens: [{ id: 'old' }] })
      slow[1].resolve({ capabilities: ['old.cap'] })
      await one
    })
    expect(result.current.tokens.map((t) => t.id)).toEqual(['new'])
    expect(result.current.capabilities).toEqual(['new.cap'])
    expect(result.current.loading).toBe(false)
  })

  it('backend', async () => {
    const slow = [deferred<unknown>(), deferred<unknown>()]
    const fast = [deferred<unknown>(), deferred<unknown>()]
    get
      .mockReturnValueOnce(slow[0].promise as never)
      .mockReturnValueOnce(slow[1].promise as never)
      .mockReturnValueOnce(fast[0].promise as never)
      .mockReturnValueOnce(fast[1].promise as never)
    const { result } = renderHook(() => useBackend())
    let one!: Promise<void>
    let two!: Promise<void>
    act(() => {
      one = result.current.load()
      two = result.current.load()
    })
    await act(async () => {
      fast[0].resolve([{ name: 'file', display_name: 'File', available: true }])
      fast[1].resolve({ backend: 'file' })
      await two
    })
    await act(async () => {
      slow[0].resolve([{ name: 'op', display_name: 'op', available: true }])
      slow[1].resolve({ backend: 'op' })
      await one
    })
    expect(result.current.current).toBe('file')
    expect(result.current.options.map((o) => o.name)).toEqual(['file'])
    expect(result.current.loading).toBe(false)
  })

  it('gateway: a status read that was in flight cannot undo a start', async () => {
    const stale = deferred<unknown>()
    get.mockReturnValueOnce(stale.promise as never)
    vi.mocked(api.post).mockResolvedValue({ running: true, address: 'a', url: 'u', active_tokens: 0 })
    const { result } = renderHook(() => useGateway())
    let read!: Promise<void>
    act(() => {
      read = result.current.refresh()
    })
    await act(async () => {
      await result.current.start()
    })
    expect(result.current.status?.running).toBe(true)
    await act(async () => {
      stale.resolve({ running: false, address: 'a', url: 'u', active_tokens: 0 })
      await read
    })
    expect(result.current.status?.running).toBe(true)
  })
})

describe('a response that arrives after unmount is dropped', () => {
  it('does not update state or throw', async () => {
    const pending = deferred<unknown>()
    get.mockReturnValueOnce(pending.promise as never)
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {})
    const { result, unmount } = renderHook(() => useConnections())
    let call!: Promise<void>
    act(() => {
      call = result.current.refresh()
    })
    unmount()
    await act(async () => {
      pending.resolve({ connections: [{ id: 'late' }] })
      await call
    })
    await waitFor(() => expect(errors).not.toHaveBeenCalled())
    errors.mockRestore()
  })
})
