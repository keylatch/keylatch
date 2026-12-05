import { act, renderHook, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { useRequest } from './useRequest'

describe('useRequest', () => {
  it('reports an abort that did not come from this request as an error, not a hang', async () => {
    const foreign = Object.assign(new Error('aborted elsewhere'), { name: 'AbortError' })
    const { result } = renderHook(() => useRequest(() => Promise.reject(foreign)))
    await waitFor(() => expect(result.current.status).toBe('error'))
  })

  it('ignores the answer of a request that was cancelled by unmount', async () => {
    let finish!: (v: string) => void
    const { result, unmount } = renderHook(() => useRequest(() => new Promise<string>((r) => (finish = r))))
    unmount()
    await act(async () => finish('late'))
    expect(result.current.status).toBe('loading')
  })

  it('goes back to loading on reload and then shows the new data', async () => {
    let n = 0
    const { result } = renderHook(() => useRequest(async () => ++n))
    await waitFor(() => expect(result.current).toMatchObject({ status: 'ready', data: 1 }))
    act(() => result.current.reload())
    expect(result.current.status).toBe('loading')
    await waitFor(() => expect(result.current).toMatchObject({ status: 'ready', data: 2 }))
  })
})
