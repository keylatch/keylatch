import { describe, it, expect } from 'vitest'
import { classifyError, errorMessage } from './errors'

const apiError = (status: number, body: string) =>
  Object.assign(new Error(`API ${status}: ${body}`), { status, body })

describe('errorMessage', () => {
  it('prefers the reason the server sent', () => {
    expect(errorMessage(apiError(403, '{"error":"this system has no platform approval prompt"}'))).toBe(
      'this system has no platform approval prompt',
    )
  })

  it('falls back to a plain-text body', () => {
    expect(errorMessage(apiError(403, 'forbidden: csrf: token missing\n'))).toBe('forbidden: csrf: token missing')
  })

  it('uses the error message when there is no body', () => {
    expect(errorMessage(new Error('network down'))).toBe('network down')
  })

  it('uses the fallback for anything else', () => {
    expect(errorMessage(undefined, 'try again')).toBe('try again')
  })
})

describe('classifyError', () => {
  const apiErr = (status: number, body = '') => Object.assign(new Error(`API ${status}`), { status, body })

  it.each([
    [401, 'unauthorized', false, /session has expired/],
    [403, 'forbidden', false, /not allowed to do that/],
    [404, 'not-found', false, /does not offer this/],
    [500, 'server', true, /gateway or daemon failed/],
    [503, 'server', true, /gateway or daemon failed/],
  ] as const)('classifies status %s as %s', (status, kind, retryable, message) => {
    const info = classifyError(apiErr(status))
    expect(info.kind).toBe(kind)
    expect(info.retryable).toBe(retryable)
    expect(info.message).toMatch(message)
  })

  it('treats a rejected fetch as the network being unreachable', () => {
    const info = classifyError(new TypeError('Failed to fetch'))
    expect(info.kind).toBe('network')
    expect(info.message).toMatch(/Cannot reach keylatch/)
    expect(info.retryable).toBe(true)
  })

  it('keeps the server reason as detail on a 5xx and as the message on another refusal', () => {
    expect(classifyError(apiErr(500, '{"error":"the gateway stopped while starting"}')).detail).toBe(
      'the gateway stopped while starting',
    )
    const refused = classifyError(apiErr(422, '{"error":"backend not supported"}'))
    expect(refused.kind).toBe('request')
    expect(refused.message).toBe('backend not supported')
  })

  it('never shows a 401 body, which is noise', () => {
    expect(classifyError(apiErr(401, '{"error":"unauthorized"}')).detail).toBeUndefined()
  })

  it('uses the fallback only when nothing else says what happened', () => {
    expect(classifyError(undefined, 'try again').message).toBe('try again')
    expect(classifyError(new Error('boom')).message).toBe('boom')
  })

  it('gives the four failures four different messages', () => {
    const messages = [401, 403, 500].map((s) => classifyError(apiErr(s)).message)
    messages.push(classifyError(new TypeError('Failed to fetch')).message)
    expect(new Set(messages).size).toBe(4)
  })
})

describe('errorMessage by kind', () => {
  it('describes a lost connection and a failed server when the body is empty', () => {
    expect(errorMessage(Object.assign(new Error('x'), { status: 0, kind: 'network', body: '' }))).toMatch(/Cannot reach/)
    expect(errorMessage(Object.assign(new Error('x'), { status: 502, body: '' }))).toMatch(/gateway or daemon failed/)
  })
})

describe('what an error shows', () => {
  const body = (status: number, text: string) => Object.assign(new Error('x'), { status, body: text })

  it('ignores a kind it does not know and falls back to the status', () => {
    const odd = Object.assign(new Error('x'), { kind: 'teapot', status: 500 })
    expect(classifyError(odd).kind).toBe('server')
    expect(classifyError(Object.assign(new Error('boom'), { kind: 'constructor' })).kind).toBe('unknown')
  })

  it('shows only the short {"error"} text as the detail, never a plain or HTML body', () => {
    expect(classifyError(body(500, '{"error":"backend locked"}')).detail).toBe('backend locked')
    expect(classifyError(body(500, 'upstream connect error')).detail).toBeUndefined()
    const page = '<html><body><h1>502 Bad Gateway</h1></body></html>'
    expect(classifyError(body(502, page)).detail).toBeUndefined()
    expect(classifyError(body(422, page)).message).not.toContain('<')
  })

  it('caps a long reason', () => {
    const long = 'x'.repeat(5000)
    const detail = classifyError(body(500, JSON.stringify({ error: long }))).detail ?? ''
    expect(detail.length).toBeLessThanOrEqual(301)
    expect(detail.endsWith('…')).toBe(true)
  })
})
