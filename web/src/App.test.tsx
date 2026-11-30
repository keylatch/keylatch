import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

vi.mock('./lib/api', async (orig) => ({
  ...(await orig<typeof import('./lib/api')>()),
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
  DEV_MOCK: false,
}))

vi.mock('./pages/Dashboard', () => ({ Dashboard: () => null }))
vi.mock('./pages/Connections', () => ({ Connections: () => null }))
vi.mock('./pages/ApprovalInbox', () => ({ ApprovalInbox: () => null }))
vi.mock('./pages/Gateway', () => ({ Gateway: () => null }))
vi.mock('./pages/Tokens', () => ({ Tokens: () => null }))
vi.mock('./pages/AgentSetup', () => ({ AgentSetup: () => null }))
vi.mock('./pages/Settings', () => ({ Settings: () => null }))
vi.mock('./pages/Diagnostics', () => ({ Diagnostics: () => null }))

import { api } from './lib/api'
import App from './App'

const get = api.get as unknown as ReturnType<typeof vi.fn>

function serve(status: unknown) {
  get.mockImplementation(async (path: string) =>
    path === '/api/status' ? status : { connections: [{ id: 'c1' }], tokens: [], capabilities: [] },
  )
}

const statusCalls = () => get.mock.calls.filter(([path]) => path === '/api/status')
const pageLinks = () => screen.queryAllByRole('link').filter((l) => l.getAttribute('href') !== '#main-content')

beforeEach(() => {
  get.mockReset()
  vi.stubGlobal('EventSource', class { close() {} addEventListener() {} onmessage = null; onerror = null })
  window.history.pushState({}, '', '/')
})

afterEach(() => vi.unstubAllGlobals())

describe('App by session scope', () => {
  it('shows the banner and no page links for a status-only session', async () => {
    serve({ ok: true, scope: 'status-only', demo: false })
    render(<App />)

    expect(await screen.findByText(/Status-only session/)).toBeInTheDocument()
    expect(pageLinks()).toHaveLength(0)
    expect(statusCalls()).toHaveLength(1)
  })

  it('hides gateway and tokens links for a setup session', async () => {
    serve({ ok: true, scope: 'setup', demo: false })
    render(<App />)

    await waitFor(() => expect(screen.getAllByRole('link', { name: 'Connections' }).length).toBeGreaterThan(0))
    expect(screen.queryByRole('link', { name: 'Gateway' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Tokens' })).not.toBeInTheDocument()
    expect(statusCalls()).toHaveLength(1)
  })

  it('shows gateway and tokens links to an admin session', async () => {
    serve({ ok: true, scope: 'admin', demo: false })
    render(<App />)

    await waitFor(() => expect(screen.getAllByRole('link', { name: 'Tokens' }).length).toBeGreaterThan(0))
    expect(screen.getAllByRole('link', { name: 'Gateway' }).length).toBeGreaterThan(0)
  })

  it('hides gateway and tokens links on a demo server', async () => {
    serve({ ok: true, scope: 'admin', demo: true })
    render(<App />)

    await waitFor(() => expect(screen.getAllByRole('link', { name: 'Connections' }).length).toBeGreaterThan(0))
    expect(screen.queryByRole('link', { name: 'Gateway' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Tokens' })).not.toBeInTheDocument()
  })

  it.each([
    ['a setup session', { ok: true, scope: 'setup', demo: false }],
    ['a demo session', { ok: true, scope: 'admin', demo: true }],
  ])('redirects a direct visit to /gateway and /tokens to the dashboard on %s', async (_name, status) => {
    for (const path of ['/gateway', '/tokens']) {
      cleanup()
      window.history.pushState({}, '', path)
      serve(status)
      render(<App />)
      await waitFor(() => expect(window.location.pathname).toBe('/'))
    }
  })

  it('shows the demo banner on a demo server', async () => {
    serve({ ok: true, scope: 'admin', demo: true })
    render(<App />)
    expect(await screen.findByText(/Demo mode/)).toBeInTheDocument()
  })

  it('shows a spinner while the status loads', () => {
    get.mockReturnValue(new Promise(() => {}))
    render(<App />)
    expect(screen.getByRole('status')).toBeInTheDocument()
    expect(pageLinks()).toHaveLength(0)
  })

  it('fails closed with a retry when the status cannot be read', async () => {
    get.mockRejectedValueOnce(new Error('offline'))
    render(<App />)

    expect(await screen.findByRole('alert')).toBeInTheDocument()
    expect(pageLinks()).toHaveLength(0)

    serve({ ok: true, scope: 'setup', demo: false })
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(screen.getAllByRole('link', { name: 'Connections' }).length).toBeGreaterThan(0))
  })

  it('fails closed on a scope it does not know', async () => {
    serve({ ok: true, scope: 'root', demo: false })
    render(<App />)

    expect(await screen.findByRole('alert')).toBeInTheDocument()
    expect(pageLinks()).toHaveLength(0)
  })
})
