import { SessionContext } from '@/lib/session'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { Tokens } from './Tokens'

vi.mock('../lib/api', () => ({
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}))

import { api } from '../lib/api'

const mockApi = api as unknown as Record<'get' | 'post' | 'delete', ReturnType<typeof vi.fn>>
const apiError = (status: number, body: string) => Object.assign(new Error(`API ${status}: ${body}`), { status, body })

const SECRET = 'header.payload-CANARY-session-token.signature'
const PROVIDER_KEY = 'CANARY-provider-key-2f6c9e1b'
const active = {
  id: 'tok-1',
  accessor: 'acc-1',
  actor: 'claude-code',
  capabilities: ['openrouter.chat.completion'],
  issued_at: '2026-11-29T10:00:00Z',
  expires_at: '2026-11-29T10:30:00Z',
}

function serve(tokens: unknown[], capabilities = ['openrouter.chat.completion']) {
  mockApi.get.mockImplementation(async (path: string) =>
    path.endsWith('/capabilities') ? { capabilities } : { tokens },
  )
}

const renderPage = () => render(<MemoryRouter><Tokens /></MemoryRouter>)

async function fillAndSubmit() {
  await userEvent.type(await screen.findByLabelText('Agent name'), 'claude-code')
  await userEvent.click(await screen.findByRole('checkbox', { name: 'openrouter.chat.completion' }))
  await userEvent.click(screen.getByRole('button', { name: 'Issue token' }))
}

beforeEach(() => {
  vi.resetAllMocks()
  Object.assign(navigator, { clipboard: { writeText: vi.fn().mockResolvedValue(undefined) } })
})

describe('Tokens page', () => {
  it('lists active tokens without any secret', async () => {
    serve([active])
    renderPage()

    expect(await screen.findByText('claude-code', { selector: 'p' })).toBeInTheDocument()
    expect(document.body.textContent).not.toContain(SECRET)
    expect(document.body.textContent).not.toContain(PROVIDER_KEY)
  })

  it('needs an agent name and at least one allowed action', async () => {
    serve([])
    renderPage()

    const submit = await screen.findByRole('button', { name: 'Issue token' })
    expect(submit).toBeDisabled()
    await userEvent.type(screen.getByLabelText('Agent name'), 'claude-code')
    expect(submit).toBeDisabled()
    await userEvent.click(await screen.findByRole('checkbox', { name: 'openrouter.chat.completion' }))
    expect(submit).toBeEnabled()
  })

  it('sends the request, shows the token once and offers the agent settings', async () => {
    serve([])
    mockApi.post.mockResolvedValue({
      ...active,
      token: SECRET,
      env: { KEYLATCH_GATEWAY_URL: 'http://127.0.0.1:7878', KEYLATCH_GATEWAY_TOKEN: SECRET },
    })
    renderPage()

    await fillAndSubmit()

    expect(mockApi.post).toHaveBeenCalledWith('/api/gateway/tokens', {
      actor: 'claude-code',
      capabilities: ['openrouter.chat.completion'],
      ttl_minutes: 30,
      max_uses: 0,
    })
    const panel = await screen.findByRole('region', { name: 'New session token' })
    expect(within(panel).getByTestId('agent-settings')).toHaveTextContent(`export KEYLATCH_GATEWAY_TOKEN='${SECRET}'`)

    await userEvent.click(within(panel).getByRole('button', { name: 'Copy settings (shell)' }))
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
      `export KEYLATCH_GATEWAY_URL='http://127.0.0.1:7878'\nexport KEYLATCH_GATEWAY_TOKEN='${SECRET}'`,
    )
    expect(await within(panel).findByRole('button', { name: 'Copied' })).toBeInTheDocument()

    await userEvent.click(within(panel).getByRole('button', { name: 'I have copied it' }))
    expect(screen.queryByRole('region', { name: 'New session token' })).not.toBeInTheDocument()
    expect(document.body.textContent).not.toContain(SECRET)
  })

  it('says so when the approval prompt is unavailable or declined', async () => {
    serve([])
    mockApi.post.mockRejectedValue(apiError(403, '{"error":"this system has no platform approval prompt"}'))
    renderPage()

    await fillAndSubmit()

    expect(await screen.findByRole('alert')).toHaveTextContent('this system has no platform approval prompt')
    expect(screen.queryByRole('region', { name: 'New session token' })).not.toBeInTheDocument()
  })

  it('tells the person how to open a session that may issue tokens', async () => {
    serve([])
    mockApi.post.mockRejectedValue(apiError(404, '404 page not found\n'))
    renderPage()

    await fillAndSubmit()

    expect(await screen.findByRole('alert')).toHaveTextContent('keylatch ui --scope token-minting')
  })

  it('revokes a token', async () => {
    serve([active])
    mockApi.delete.mockResolvedValue(undefined)
    renderPage()

    serve([])
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke token for claude-code' }))

    expect(mockApi.delete).toHaveBeenCalledWith('/api/gateway/tokens/tok-1')
    expect(await screen.findByText('No active tokens.')).toBeInTheDocument()
  })

  it('sends a person with no connected provider to Connections', async () => {
    serve([], [])
    renderPage()

    expect(await screen.findByRole('link', { name: 'Connect one' })).toHaveAttribute('href', '/connections')
  })
})

describe('Tokens page by scope', () => {
  it('is read-only for an admin session that cannot mint', async () => {
    serve([active])
    render(
      <SessionContext.Provider value={{ scope: 'admin', demo: false }}>
        <MemoryRouter><Tokens /></MemoryRouter>
      </SessionContext.Provider>,
    )

    expect(await screen.findByRole('button', { name: /Revoke token/ })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Issue token' })).not.toBeInTheDocument()
    expect(screen.getByText(/token-minting/)).toBeInTheDocument()
  })
})
