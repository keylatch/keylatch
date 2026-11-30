import { render, screen, waitFor } from '@testing-library/react'

vi.mock('./lib/api', () => ({
  api: { get: vi.fn() },
  DEV_MOCK: false,
  scopeAtLeast: (have: string, need: string) => {
    const r = ['status-only', 'setup', 'admin', 'token-minting']
    return r.indexOf(have) >= r.indexOf(need)
  },
}))

import { api } from './lib/api'
import App from './App'

const get = api.get as unknown as ReturnType<typeof vi.fn>

beforeEach(() => {
  vi.stubGlobal('EventSource', class { close() {} addEventListener() {} onmessage = null; onerror = null })
  get.mockReset()
  window.history.pushState({}, '', '/')
})

describe('App by session scope', () => {
  it('shows the banner and no page links for a status-only session', async () => {
    get.mockResolvedValue({ ok: true, scope: 'status-only', demo: false })
    render(<App />)

    expect(await screen.findByText(/Status-only session/)).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Dashboard|Connections|Approvals|Gateway|Tokens|Settings/ })).not.toBeInTheDocument()
    expect(screen.queryAllByRole('link').filter((l) => l.getAttribute('href') !== '#main-content')).toHaveLength(0)
    expect(get).toHaveBeenCalledTimes(1)
    expect(get).toHaveBeenCalledWith('/api/status', expect.anything())
  })

  it('hides gateway and tokens links for a setup session', async () => {
    get.mockResolvedValue({ ok: true, scope: 'setup', demo: false })
    render(<App />)

    await waitFor(() => expect(screen.getAllByRole('link', { name: 'Connections' }).length).toBeGreaterThan(0))
    expect(screen.queryByRole('link', { name: 'Gateway' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Tokens' })).not.toBeInTheDocument()
    expect(screen.queryByText(/Status-only session/)).not.toBeInTheDocument()
  })
})
