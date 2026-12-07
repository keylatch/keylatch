/**
 * Error classification for API calls. Everything here reads errors structurally
 * (a numeric `status`, a string `body`), so it works with any module that throws
 * the same shape and never has to import the API client.
 */

export type ErrorKind =
  /** 401: the session is missing or has expired. */
  | 'unauthorized'
  /** 403: the session is valid but may not do this. */
  | 'forbidden'
  /** 404: the route or record does not exist. */
  | 'not-found'
  /** 5xx: the gateway or daemon failed while handling the call. */
  | 'server'
  /** The request never got an answer. */
  | 'network'
  /** Any other 4xx: the server refused the request and said why. */
  | 'request'
  | 'unknown'

export interface ErrorInfo {
  kind: ErrorKind
  /** A short heading. */
  title: string
  /** One or two sentences a person can act on. */
  message: string
  /** The reason the server gave, when it gave one worth showing. */
  detail?: string
  /** Whether trying the same call again can help. */
  retryable: boolean
}

export const NETWORK_MESSAGE =
  'Cannot reach keylatch. Check that the keylatch daemon is still running, then try again.'

/** Maps an HTTP status to a kind. Status 0 is a request that got no answer. */
export function kindFromStatus(status: number): ErrorKind {
  if (status === 0) return 'network'
  if (status === 401) return 'unauthorized'
  if (status === 403) return 'forbidden'
  if (status === 404) return 'not-found'
  if (status >= 500) return 'server'
  if (status >= 400) return 'request'
  return 'unknown'
}

function statusOf(err: unknown): number | undefined {
  if (err && typeof err === 'object' && 'status' in err) {
    const status = (err as { status: unknown }).status
    if (typeof status === 'number') return status
  }
  return undefined
}

const MAX_DETAIL = 300

const KINDS: readonly ErrorKind[] = ['unauthorized', 'forbidden', 'not-found', 'server', 'network', 'request', 'unknown']

function shorten(text: string): string {
  return text.length > MAX_DETAIL ? `${text.slice(0, MAX_DETAIL).trimEnd()}…` : text
}

/**
 * The reason the server sent: its `{"error": "..."}` text, else (unless `jsonOnly`) a plain-text
 * body. Markup (such as an error page from a proxy) is never a reason, and the text is capped.
 */
export function serverDetail(err: unknown, options: { jsonOnly?: boolean } = {}): string | undefined {
  if (err && typeof err === 'object' && 'body' in err && typeof (err as { body: unknown }).body === 'string') {
    const body = (err as { body: string }).body
    try {
      const parsed = JSON.parse(body) as { error?: unknown }
      if (typeof parsed.error === 'string' && parsed.error.trim()) return shorten(parsed.error.trim())
    } catch {
      // The body is plain text; fall through to it.
    }
    const text = body.trim()
    if (!options.jsonOnly && text && !text.startsWith('<')) return shorten(text)
  }
  return undefined
}

function kindOf(err: unknown): ErrorKind {
  if (err && typeof err === 'object' && 'kind' in err) {
    const kind = (err as { kind: unknown }).kind
    if (typeof kind === 'string' && (KINDS as readonly string[]).includes(kind)) return kind as ErrorKind
  }
  const status = statusOf(err)
  if (status !== undefined) return kindFromStatus(status)
  // fetch rejects with a TypeError when the request never reaches a server.
  if (err instanceof TypeError) return 'network'
  return 'unknown'
}

const COPY: Record<ErrorKind, { title: string; message: string; retryable: boolean }> = {
  unauthorized: {
    title: 'Session expired',
    message:
      'Your session has expired, or you are not signed in. A tab you open by hand is not signed in. Open Keylatch again, or run keylatch ui, to start a new session.',
    retryable: false,
  },
  forbidden: {
    title: 'Not allowed',
    message:
      'This session is not allowed to do that. Open Keylatch with a session that has the access this page needs.',
    retryable: false,
  },
  'not-found': {
    title: 'Not available',
    message: 'The server does not offer this. It may belong to a different session scope or version.',
    retryable: false,
  },
  server: {
    title: 'Keylatch failed',
    message:
      'The gateway or daemon failed while handling this request. Try again; if it keeps failing, run "keylatch doctor" in a terminal.',
    retryable: true,
  },
  network: {
    title: 'Cannot reach keylatch',
    message: NETWORK_MESSAGE,
    retryable: true,
  },
  request: {
    title: 'Request refused',
    message: 'The server refused this request.',
    retryable: true,
  },
  unknown: {
    title: 'Something went wrong',
    message: 'Something went wrong.',
    retryable: true,
  },
}

/** Classifies a failed call into the copy and retry advice every error view shows. */
export function classifyError(err: unknown, fallback?: string): ErrorInfo {
  const kind = kindOf(err)
  const copy = COPY[kind]
  const raw = serverDetail(err)
  // The detail under the message is only ever the server's short {"error"} text.
  const detail =
    kind === 'network' || kind === 'unauthorized' ? undefined : serverDetail(err, { jsonOnly: true })
  let message = copy.message
  if (kind === 'unknown' || kind === 'request') {
    const own = raw ?? (err instanceof Error && err.message ? err.message : undefined)
    if (own) message = own
    else if (fallback) message = fallback
    return { kind, title: copy.title, message, retryable: copy.retryable }
  }
  return { kind, title: copy.title, message, detail, retryable: copy.retryable }
}

/**
 * errorMessage returns the reason an API call failed in words a person can act
 * on: the server's `{"error": "..."}` text when there is one, else a message for
 * the kind of failure, else the error's own message.
 */
export function errorMessage(err: unknown, fallback = 'Something went wrong'): string {
  const detail = serverDetail(err)
  if (detail) return detail
  const kind = kindOf(err)
  if (kind !== 'unknown' && kind !== 'request') return COPY[kind].message
  if (err instanceof Error && err.message) return err.message
  return fallback
}
