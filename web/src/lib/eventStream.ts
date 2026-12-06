/**
 * Server-sent events read through fetch, so the request carries the session
 * proof header. EventSource cannot send headers, and the proof must never go
 * in a URL.
 *
 * Like EventSource, it reconnects when the server ends the stream or the
 * connection drops, and stops for good when the server refuses the request.
 */

import { proofHeaders } from './api'

export interface EventStreamHandlers {
  /** The server accepted the stream. */
  onOpen: () => void
  /** An event with the watched name arrived. */
  onEvent: () => void
  /** The stream failed or ended; it reconnects unless the server refused it. */
  onError: () => void
}

/** How long to wait before reconnecting, as EventSource does by default. */
export const RECONNECT_MS = 3000

/** Watches path for events named name. Returns a function that stops watching. */
export function watchEvents(path: string, name: string, handlers: EventStreamHandlers): () => void {
  const controller = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined

  const connect = async () => {
    let refused = false
    try {
      const res = await fetch(path, {
        headers: { Accept: 'text/event-stream', ...proofHeaders() },
        credentials: 'same-origin',
        cache: 'no-store',
        signal: controller.signal,
      })
      if (!res.ok || !res.body) {
        refused = true
        throw new Error(`event stream refused: ${res.status}`)
      }
      handlers.onOpen()
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader()
      let buffer = ''
      for (;;) {
        const { value, done } = await reader.read()
        if (done) break
        buffer += value.replace(/\r\n?/g, '\n')
        let end: number
        while ((end = buffer.indexOf('\n\n')) >= 0) {
          const block = buffer.slice(0, end)
          buffer = buffer.slice(end + 2)
          const event = block.split('\n').find((line) => line.startsWith('event:'))
          if (event && event.slice('event:'.length).trim() === name) handlers.onEvent()
        }
      }
    } catch {
      if (controller.signal.aborted) return
    }
    if (controller.signal.aborted) return
    handlers.onError()
    if (!refused) timer = setTimeout(() => void connect(), RECONNECT_MS)
  }

  void connect()
  return () => {
    controller.abort()
    clearTimeout(timer)
  }
}
