/**
 * Typed fetch wrapper for the keylatch API.
 *
 * Security: every request carries the session proof the bootstrap page put in
 * sessionStorage. Browsers send the session cookie to every port on 127.0.0.1,
 * but sessionStorage belongs to this exact origin, so a page or server on
 * another port never has the proof. All write methods also include the
 * X-CSRF-Token header read from the kl_csrf cookie (double-submit pattern).
 *
 * Mock mode: only in `vite dev` with VITE_DEV_MOCK=true. The mock data is
 * imported behind import.meta.env.DEV, so production bundles never contain it.
 */

import { NETWORK_MESSAGE, kindFromStatus, type ErrorKind } from './errors'

function getCsrfToken(): string {
  const match = document.cookie.match(/(?:^|;\s*)kl_csrf=([^;]+)/)
  return match ? decodeURIComponent(match[1]) : ''
}

/** Where the bootstrap page keeps the session proof, and the header that carries it. */
export const PROOF_KEY = 'keylatch.proof'
export const PROOF_HEADER = 'X-Keylatch-Proof'

/** The headers that prove a request comes from the page Keylatch opened. Empty when this tab has no proof. */
export function proofHeaders(): Record<string, string> {
  let proof: string | null = null
  try {
    proof = sessionStorage.getItem(PROOF_KEY)
  } catch {
    // Storage blocked for this site: the server answers 401 and the page says to open Keylatch again.
  }
  return proof ? { [PROOF_HEADER]: proof } : {}
}

type Method = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH'

const WRITE_METHODS: Method[] = ['POST', 'PUT', 'DELETE', 'PATCH']

export interface RequestOptions {
  signal?: AbortSignal
}

/** True only in the Vite dev server with VITE_DEV_MOCK=true; always false in a production build. */
export const DEV_MOCK = import.meta.env.DEV && import.meta.env.VITE_DEV_MOCK === 'true'

async function request<T>(method: Method, path: string, body?: unknown, opts?: RequestOptions): Promise<T> {
  // Mock mode: return stub data, skip CSRF / network entirely.
  if (DEV_MOCK) {
    const mock = await import('./mockData')
    if (WRITE_METHODS.includes(method)) {
      const patched = mock.mockPatch(path, body)
      if (patched !== undefined) return patched as T
      return undefined as T
    }
    const stub = mock.mockGet(path)
    if (stub !== undefined) return stub as T
    // Unknown GET: fall through to real fetch so Vite HMR still works.
  }

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...proofHeaders(),
  }

  if (WRITE_METHODS.includes(method)) {
    const csrf = getCsrfToken()
    if (!csrf) {
      throw new ApiError(0, 'CSRF token not available — try refreshing the page', 'request')
    }
    headers['X-CSRF-Token'] = csrf
  }

  let res: Response
  try {
    res = await fetch(path, {
      method,
      headers,
      credentials: 'same-origin',
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: opts?.signal,
    })
  } catch (err) {
    // An aborted request is the caller's own doing, not a failure to report.
    if (err instanceof Error && err.name === 'AbortError') throw err
    throw new ApiError(0, NETWORK_MESSAGE, 'network')
  }

  if (!res.ok) {
    const text = await res.text().catch(() => 'unknown error')
    throw new ApiError(res.status, text)
  }

  // 204 No Content
  if (res.status === 204) {
    return undefined as T
  }

  return res.json() as Promise<T>
}

export class ApiError extends Error {
  /** What kind of failure this was, so a view can say the right thing. */
  public readonly kind: ErrorKind

  constructor(
    public readonly status: number,
    /** The response body as sent, so callers can read a server-supplied reason. */
    public readonly body: string,
    kind?: ErrorKind
  ) {
    super(`API ${status}: ${body}`)
    this.name = 'ApiError'
    this.kind = kind ?? kindFromStatus(status)
  }
}

export const api = {
  get: <T>(path: string, opts?: RequestOptions) => request<T>('GET', path, undefined, opts),
  post: <T>(path: string, body?: unknown, opts?: RequestOptions) => request<T>('POST', path, body, opts),
  put: <T>(path: string, body?: unknown, opts?: RequestOptions) => request<T>('PUT', path, body, opts),
  delete: <T>(path: string, opts?: RequestOptions) => request<T>('DELETE', path, undefined, opts),
  patch: <T>(path: string, body?: unknown, opts?: RequestOptions) => request<T>('PATCH', path, body, opts),
}
