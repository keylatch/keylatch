import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { PROOF_HEADER, PROOF_KEY } from './api'
import { RECONNECT_MS, watchEvents } from './eventStream'

/** A streaming response that sends chunks, then ends. */
function streamOf(chunks: string[], status = 200) {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const c of chunks) controller.enqueue(new TextEncoder().encode(c))
      controller.close()
    },
  })
  return new Response(body, { status, headers: { 'Content-Type': 'text/event-stream' } })
}

const handlers = () => ({ onOpen: vi.fn(), onEvent: vi.fn(), onError: vi.fn() })

beforeEach(() => {
  vi.useFakeTimers()
  sessionStorage.setItem(PROOF_KEY, 'proof-value')
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  sessionStorage.clear()
})

describe('watchEvents', () => {
  it('sends the session proof as a header, never in the URL', async () => {
    const stub = vi.fn(async () => streamOf([]))
    vi.stubGlobal('fetch', stub)
    const stop = watchEvents('/api/approvals/stream', 'approval', handlers())
    await vi.waitFor(() => expect(stub).toHaveBeenCalled())
    stop()

    const [url, init] = stub.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('/api/approvals/stream')
    expect((init.headers as Record<string, string>)[PROOF_HEADER]).toBe('proof-value')
  })

  it('reports each named event, also when it arrives split across chunks', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => streamOf(['event: approval\ndata: {}\n\nevent: other\ndata: {}\n\nevent: appr', 'oval\r\ndata: {}\r\n\r\n'])))
    const h = handlers()
    const stop = watchEvents('/api/approvals/stream', 'approval', h)
    await vi.waitFor(() => expect(h.onEvent).toHaveBeenCalledTimes(2))
    expect(h.onOpen).toHaveBeenCalledTimes(1)
    stop()
  })

  it('reconnects after the server ends the stream', async () => {
    const stub = vi.fn(async () => streamOf(['event: approval\ndata: {}\n\n']))
    vi.stubGlobal('fetch', stub)
    const h = handlers()
    const stop = watchEvents('/api/approvals/stream', 'approval', h)
    await vi.waitFor(() => expect(h.onError).toHaveBeenCalledTimes(1))
    await vi.advanceTimersByTimeAsync(RECONNECT_MS)
    await vi.waitFor(() => expect(stub).toHaveBeenCalledTimes(2))
    stop()
  })

  it('stops for good when the server refuses the stream', async () => {
    const stub = vi.fn(async () => new Response('unauthorized', { status: 401 }))
    vi.stubGlobal('fetch', stub)
    const h = handlers()
    watchEvents('/api/approvals/stream', 'approval', h)
    await vi.waitFor(() => expect(h.onError).toHaveBeenCalledTimes(1))
    await vi.advanceTimersByTimeAsync(RECONNECT_MS * 3)
    expect(stub).toHaveBeenCalledTimes(1)
    expect(h.onOpen).not.toHaveBeenCalled()
  })

  it('stops reconnecting once stopped', async () => {
    const stub = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'))
    vi.stubGlobal('fetch', stub)
    const h = handlers()
    const stop = watchEvents('/api/approvals/stream', 'approval', h)
    await vi.waitFor(() => expect(h.onError).toHaveBeenCalledTimes(1))
    stop()
    await vi.advanceTimersByTimeAsync(RECONNECT_MS * 3)
    expect(stub).toHaveBeenCalledTimes(1)
  })
})
