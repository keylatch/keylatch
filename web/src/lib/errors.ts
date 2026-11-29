/**
 * errorMessage returns the reason an API call failed in words a person can act
 * on: the server's `{"error": "..."}` text when there is one, else the error's
 * own message. It reads the error structurally so it works with any module that
 * throws the same shape.
 */
export function errorMessage(err: unknown, fallback = 'Something went wrong'): string {
  if (err && typeof err === 'object' && 'body' in err && typeof (err as { body: unknown }).body === 'string') {
    const body = (err as { body: string }).body
    try {
      const parsed = JSON.parse(body) as { error?: unknown }
      if (typeof parsed.error === 'string' && parsed.error) return parsed.error
    } catch {
      // The body is plain text; fall through to it.
    }
    if (body.trim()) return body.trim()
  }
  if (err instanceof Error && err.message) return err.message
  return fallback
}
