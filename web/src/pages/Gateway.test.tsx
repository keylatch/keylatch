import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { Gateway } from './Gateway'

vi.mock('../lib/api', () => ({
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}))

import { api } from '../lib/api'

const mockApi = api as unknown as Record<'get' | 'post', ReturnType<typeof vi.fn>>
const apiError = (status: number, body: string) => Object.assign(new Error(`API ${status}: ${body}`), { status, body })

const stopped = { running: false, address: '127.0.0.1:7878', url: 'http://127.0.0.1:7878', active_tokens: 0 }
const running = { ...stopped, running: true, pid: 99, active_tokens: 2 }
const backends = [{ name: 'file', display_name: 'Local File (encrypted)', available: true }]

function serve(opts: { gateway?: unknown; backend?: string } = {}) {
  mockApi.get.mockImplementation(async (path: string) => {
    if (path === '/v1/backends') return backends
    if (path === '/api/backend') return { backend: opts.backend ?? 'file' }
    return opts.gateway ?? stopped
  })
}

const renderPage = () => render(<MemoryRouter><Gateway /></MemoryRouter>)

beforeEach(() => vi.resetAllMocks())

describe('Gateway page', () => {
  it('shows a stopped gateway and starts it', async () => {
    serve()
    mockApi.post.mockResolvedValue(running)
    renderPage()

    expect(await screen.findByText('Stopped')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Start gateway' }))

    expect(mockApi.post).toHaveBeenCalledWith('/api/gateway/start', {})
    expect(await screen.findByText('Running')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Stop gateway' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Give an agent a token' })).toHaveAttribute('href', '/tokens')
  })

  it('stops a running gateway', async () => {
    serve({ gateway: running })
    mockApi.post.mockResolvedValue(stopped)
    renderPage()

    await userEvent.click(await screen.findByRole('button', { name: 'Stop gateway' }))

    expect(mockApi.post).toHaveBeenCalledWith('/api/gateway/stop', {})
    expect(await screen.findByText('Stopped')).toBeInTheDocument()
  })

  it('counts the active tokens', async () => {
    serve({ gateway: running })
    renderPage()

    expect(await screen.findByText('2 active tokens')).toBeInTheDocument()
  })

  it('explains why the gateway did not start', async () => {
    serve()
    mockApi.post.mockRejectedValue(apiError(500, '{"error":"the gateway stopped while starting: backend locked"}'))
    renderPage()

    await userEvent.click(await screen.findByRole('button', { name: 'Start gateway' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('the gateway stopped while starting: backend locked')
    expect(screen.getByText('Stopped')).toBeInTheDocument()
  })

  it('checks the vault backend and reports the result', async () => {
    serve()
    mockApi.post.mockResolvedValue({ ok: false, backend: 'file', error: 'keyring is locked' })
    renderPage()

    await userEvent.click(await screen.findByRole('button', { name: 'Check backend' }))

    expect(mockApi.post).toHaveBeenCalledWith('/api/backend/check', {})
    expect(await screen.findByRole('alert')).toHaveTextContent('keyring is locked')
    expect(screen.getByText('Local File (encrypted)')).toBeInTheDocument()
  })

  it('points to Settings when no backend is chosen', async () => {
    serve({ backend: '' })
    renderPage()

    expect(await screen.findByText(/No backend is chosen yet/)).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Check backend' })).not.toBeInTheDocument())
  })
})
