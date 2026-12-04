/**
 * A fake keylatch server for tests that render real pages: it answers `fetch` the way the
 * API does, or fails every call the way a broken server does. Nothing here is a credential.
 */
import { vi } from 'vitest'

export const connection = {
  id: 'default/github/work',
  name: 'github',
  provider: 'github',
  account: 'work',
  namespace: 'default',
  status: 'ok',
  risk: 'low',
  fields: [{ name: 'token', mode: 'direct' }],
}

export const approval = {
  token: 'apv_' + 'a'.repeat(32),
  connection: 'github',
  actor: 'agent',
  capability: 'run:contained',
  summary: 'Command: ["deploy"]\nTTL: 5m',
  request_hash: 'request-hash',
  digest: 'b'.repeat(64),
  status: 'pending',
  created_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 300_000).toISOString(),
}

const backends = [
  { name: 'file', display_name: 'Local File (encrypted)', available: true },
  { name: 'op', display_name: '1Password CLI', available: false, install_hint: 'Install: brew install 1password-cli' },
]

const settings = {
  approval_ttl_seconds: 60,
  approval_ttl_max_seconds: 3600,
  advanced_mode: false,
  operating_mode: 'standard',
  experimental: false,
  approval_policy: 'prompt',
  active_backend: 'file',
}

const doctor = {
  exit: 1,
  healthy: true,
  warnings: true,
  version: '1.0.0',
  platform: 'linux',
  sections: [{ name: 'daemon', ok: true, has_warn: true, check_count: 2 }],
  checks: [
    { name: 'daemon', section: 'daemon', ok: true, detail: 'running' },
    { name: 'backend', section: 'daemon', ok: true, warn: true, detail: 'slow to answer', fix: 'Run keylatch doctor' },
  ],
}

const routes: Record<string, unknown> = {
  '/api/status': { ok: true, kek_loaded: true, scope: 'token-minting', demo: false },
  '/api/connections': { connections: [connection] },
  '/api/approvals': [approval],
  '/api/settings': settings,
  '/api/password-managers': { op: false, aws_sm: false, hashivault: false },
  '/api/backend': { backend: 'file' },
  '/api/doctor': doctor,
  '/api/gateway': { running: false, address: '127.0.0.1:7878', url: 'http://127.0.0.1:7878', active_tokens: 0 },
  '/api/gateway/tokens': {
    tokens: [
      {
        id: 'tok-1',
        accessor: 'acc-1',
        actor: 'claude-code',
        capabilities: ['openrouter.chat.completion'],
        issued_at: '2026-11-29T10:00:00Z',
        expires_at: '2026-11-29T10:30:00Z',
      },
    ],
  },
  '/api/gateway/capabilities': { capabilities: ['openrouter.chat.completion'] },
  '/api/backend/check': { ok: true, backend: 'file' },
  '/v1/connect': { ok: true },
  '/v1/backends': backends,
  '/v1/providers/openrouter': { fields: [{ name: 'api_key', label: 'API Key', required: true }] },
  '/v1/providers': [
    { slug: 'openrouter', display_name: 'OpenRouter', category: 'llm' },
    { slug: 'github', display_name: 'GitHub', category: 'developer' },
  ],
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

/** Serves the routes above, plus any `overrides`, and answers anything else with 404. */
export function serveApi(overrides: Record<string, unknown> = {}) {
  document.cookie = 'kl_csrf=test-csrf'
  const all = { ...routes, ...overrides }
  const fetchStub = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
    const path = String(input).split('?')[0]
    return path in all ? json(200, all[path]) : json(404, { error: 'not found' })
  })
  vi.stubGlobal('fetch', fetchStub)
  return fetchStub
}

/** A fetch result for a failure: a rejection for the network, else a bodiless response. */
async function respondFailure(failure: Failure): Promise<Response> {
  if (failure.status === undefined) throw new TypeError('Failed to fetch')
  return new Response('', { status: failure.status })
}

export type Failure = { name: string; status?: number }

/** The four ways a call fails that a page has to tell apart. */
export const FAILURES: Failure[] = [
  { name: '401', status: 401 },
  { name: '403', status: 403 },
  { name: '404', status: 404 },
  { name: '500', status: 500 },
  { name: 'network' },
]

/** Makes every call fail with `failure`: an HTTP status, or a rejected fetch for the network. */
export function failApi(failure: Failure) {
  document.cookie = 'kl_csrf=test-csrf'
  const fetchStub = vi.fn(async () => respondFailure(failure))
  vi.stubGlobal('fetch', fetchStub)
  return fetchStub
}

/**
 * Serves the routes as `serveApi` does, except that the paths in `failing` fail the way their
 * `Failure` says. This is how a page meets a partial outage: some calls work and some do not.
 */
export function serveApiWithFailures(failing: Record<string, Failure>, overrides: Record<string, unknown> = {}) {
  const healthy = serveApi(overrides)
  const fetchStub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input).split('?')[0]
    return path in failing ? respondFailure(failing[path]) : healthy(input, init)
  })
  vi.stubGlobal('fetch', fetchStub)
  return fetchStub
}
