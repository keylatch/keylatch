import { describe, it, expect } from 'vitest'
import { errorMessage } from './errors'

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
