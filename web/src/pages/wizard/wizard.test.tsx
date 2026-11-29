import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { StepBackend } from './StepBackend'
import { StepConnect } from './StepConnect'
import { StepGateway } from './StepGateway'

vi.mock('../../lib/api', () => ({
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}))

import { api } from '../../lib/api'

const mockApi = api as unknown as Record<'get' | 'post' | 'put', ReturnType<typeof vi.fn>>
const apiError = (status: number, body: string) => Object.assign(new Error(`API ${status}: ${body}`), { status, body })

const PROVIDER_KEY = 'CANARY-provider-key-2f6c9e1b'

beforeEach(() => vi.resetAllMocks())

describe('StepBackend', () => {
  const offered = [
    { name: 'file', display_name: 'Local File (encrypted)', available: true },
    { name: 'op', display_name: '1Password CLI', available: false, install_hint: 'Install: brew install 1password-cli' },
  ]
  const serve = () =>
    mockApi.get.mockImplementation(async (path: string) => (path === '/v1/backends' ? offered : { backend: '' }))

  it('offers exactly what the server lists and marks what is missing', async () => {
    serve()
    render(<StepBackend onNext={vi.fn()} />)

    expect(await screen.findByRole('button', { name: /Local File/ })).toBeEnabled()
    expect(screen.getByRole('button', { name: /1Password CLI/ })).toBeDisabled()
    expect(screen.getByText('Install: brew install 1password-cli')).toBeInTheDocument()
    expect(screen.queryByText(/Keychain/)).not.toBeInTheDocument()
  })

  it('sets up and checks the chosen backend before moving on', async () => {
    serve()
    mockApi.put.mockResolvedValue({ ok: true })
    mockApi.post.mockResolvedValue({ ok: true, backend: 'file' })
    const onNext = vi.fn()
    render(<StepBackend onNext={onNext} />)

    await userEvent.click(await screen.findByRole('button', { name: /Local File/ }))

    await waitFor(() => expect(onNext).toHaveBeenCalledWith('file'))
    expect(mockApi.put).toHaveBeenCalledWith('/api/backend', { backend: 'file' })
    expect(mockApi.post).toHaveBeenCalledWith('/api/backend/check', {})
  })

  it('stays on the step when the backend does not answer', async () => {
    serve()
    mockApi.put.mockResolvedValue({ ok: true })
    mockApi.post.mockResolvedValue({ ok: false, backend: 'file', error: 'keyring is locked' })
    const onNext = vi.fn()
    render(<StepBackend onNext={onNext} />)

    await userEvent.click(await screen.findByRole('button', { name: /Local File/ }))

    expect(await screen.findByRole('alert')).toHaveTextContent('keyring is locked')
    expect(onNext).not.toHaveBeenCalled()
  })

  it('shows the server refusing a backend', async () => {
    serve()
    mockApi.put.mockRejectedValue(apiError(422, '{"error":"backend not supported"}'))
    render(<StepBackend onNext={vi.fn()} />)

    await userEvent.click(await screen.findByRole('button', { name: /Local File/ }))

    expect(await screen.findByRole('alert')).toHaveTextContent('backend not supported')
  })
})

describe('StepConnect', () => {
  const providers = [{ slug: 'openrouter', display_name: 'OpenRouter', category: 'ai' }]

  async function pickAndType(key: string) {
    mockApi.get.mockResolvedValue(providers)
    render(<StepConnect backend="file" onSuccess={vi.fn()} />)
    await userEvent.click(await screen.findByRole('button', { name: /OpenRouter/ }))
    await userEvent.type(screen.getByLabelText(/API Key/), key)
  }

  it('stores the key through the server and forgets it', async () => {
    mockApi.post.mockResolvedValue({ ok: true, status: 'stored' })
    const onSuccess = vi.fn()
    mockApi.get.mockResolvedValue(providers)
    render(<StepConnect backend="file" onSuccess={onSuccess} />)
    await userEvent.click(await screen.findByRole('button', { name: /OpenRouter/ }))
    await userEvent.type(screen.getByLabelText(/API Key/), PROVIDER_KEY)

    await userEvent.click(screen.getByRole('button', { name: 'Connect' }))

    await waitFor(() => expect(onSuccess).toHaveBeenCalledWith('openrouter'))
    expect(mockApi.post).toHaveBeenCalledWith('/v1/connect', { provider: 'openrouter', api_key: PROVIDER_KEY, backend: 'file' })
    expect(screen.getByLabelText(/API Key/)).toHaveValue('')
    expect(document.body.textContent).not.toContain(PROVIDER_KEY)
  })

  it('shows the server reason and keeps the page free of the key', async () => {
    await pickAndType(PROVIDER_KEY)
    mockApi.post.mockResolvedValue({ ok: false, error: 'connection storage unavailable' })

    await userEvent.click(screen.getByRole('button', { name: 'Connect' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('connection storage unavailable')
    expect(document.body.textContent).not.toContain(PROVIDER_KEY)
  })
})

describe('StepGateway', () => {
  const stopped = { running: false, address: '127.0.0.1:7878', url: 'http://127.0.0.1:7878', active_tokens: 0 }

  it('starts the gateway and moves on', async () => {
    mockApi.get.mockResolvedValue(stopped)
    mockApi.post.mockResolvedValue({ ...stopped, running: true, pid: 5 })
    const onSuccess = vi.fn()
    render(<StepGateway onSuccess={onSuccess} />)

    await userEvent.click(await screen.findByRole('button', { name: 'Start gateway' }))

    await waitFor(() => expect(onSuccess).toHaveBeenCalled())
    expect(mockApi.post).toHaveBeenCalledWith('/api/gateway/start', {})
  })

  it('stays put and says why when the gateway cannot start', async () => {
    mockApi.get.mockResolvedValue(stopped)
    mockApi.post.mockRejectedValue(apiError(500, '{"error":"the backend is locked"}'))
    const onSuccess = vi.fn()
    render(<StepGateway onSuccess={onSuccess} />)

    await userEvent.click(await screen.findByRole('button', { name: 'Start gateway' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('the backend is locked')
    expect(onSuccess).not.toHaveBeenCalled()
  })

  it('offers Continue when the gateway already runs', async () => {
    mockApi.get.mockResolvedValue({ ...stopped, running: true, pid: 5 })
    const onSuccess = vi.fn()
    render(<StepGateway onSuccess={onSuccess} />)

    await userEvent.click(await screen.findByRole('button', { name: 'Continue' }))

    expect(onSuccess).toHaveBeenCalled()
    expect(mockApi.post).not.toHaveBeenCalled()
  })
})
