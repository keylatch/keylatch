import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactElement } from 'react'
import type { Mock } from 'vitest'
import { copy, type StepState } from './onboarding'
import type { OnboardingStepId } from '@/lib/types'
import { StepVault } from './StepVault'
import { StepConnect } from './StepConnect'
import { StepBroker } from './StepBroker'
import { StepAgents } from './StepAgents'
import { StepCheck } from './StepCheck'
import { StepTry } from './StepTry'
import type { StepProps } from './StepShell'

vi.mock('../../lib/api', async (orig) => ({
  ...(await orig<typeof import('../../lib/api')>()),
  api: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}))

import { api } from '../../lib/api'

const mockApi = api as unknown as Record<'get' | 'post', ReturnType<typeof vi.fn>>
const apiError = (status: number, body: unknown) =>
  Object.assign(new Error(`API ${status}`), { status, body: typeof body === 'string' ? body : JSON.stringify(body) })

const KEY = 'CANARY-provider-key-2f6c9e1b'
const text = (id: OnboardingStepId) => copy.paths.desktop[id]

type Spied = Omit<StepProps, 'onDone' | 'onSkip'> & { onDone: Mock<() => void>; onSkip: Mock<() => void> }

function props(id: OnboardingStepId, step: Partial<StepState> = {}): Spied {
  return {
    step: { id, status: 'pending', title: text(id).title, ...step },
    text: text(id),
    onDone: vi.fn(),
    onSkip: vi.fn(),
    focusHeading: false,
  }
}

const show = (ui: ReactElement) => render(ui)

beforeEach(() => vi.resetAllMocks())

describe('every step', () => {
  it.each(copy.steps)('shows its title, prompt and hint from the shared copy: %s', async (id) => {
    mockApi.get.mockResolvedValue({ choices: [], agents: [], results: [], installed: false, available: true, note: '', adopt: '' })
    mockApi.post.mockResolvedValue({ check: { healthy: true, passed: 1, total: 1, problems: [] } })
    const p = props(id)
    const views: Record<OnboardingStepId, ReactElement> = {
      vault: <StepVault {...p} />,
      connect: <StepConnect {...p} />,
      broker: <StepBroker {...p} extras={[]} />,
      agents: <StepAgents {...p} />,
      check: <StepCheck {...p} />,
      try: <StepTry {...p} />,
    }
    show(views[id])
    expect(await screen.findByRole('heading', { level: 1, name: text(id).title })).toBeInTheDocument()
    expect(screen.getByText(text(id).prompt)).toBeInTheDocument()
    expect(screen.getByText(text(id).hint)).toBeInTheDocument()
  })
})

describe('step 1: vault', () => {
  const choices = copy.paths.desktop.vault.choices!.map((c) => ({
    ...c,
    installed: c.id === 'keychain',
    signed_in: c.id === 'keychain',
    configured: false,
  }))

  it('offers the three choices in order: OS keychain, 1Password, Bitwarden', async () => {
    mockApi.get.mockResolvedValue({ choices, configured: '' })
    show(<StepVault {...props('vault')} />)

    const radios = await screen.findAllByRole('radio')
    expect(radios.map((r) => (r as HTMLInputElement).value)).toEqual(['keychain', '1password', 'bitwarden'])
    expect(radios.map((r) => r.closest('label')?.textContent)).toEqual([
      expect.stringContaining('OS keychain'),
      expect.stringContaining('1Password'),
      expect.stringContaining('Bitwarden'),
    ])
    expect(mockApi.get).toHaveBeenCalledWith('/api/onboarding/vault', expect.anything())
  })

  it('preselects the OS keychain, the default, and says what is missing for the others', async () => {
    mockApi.get.mockResolvedValue({ choices, configured: '' })
    show(<StepVault {...props('vault')} />)

    expect(await screen.findByRole('radio', { name: /OS keychain/ })).toBeChecked()
    expect(screen.getByRole('radio', { name: /1Password/ })).not.toBeChecked()
    expect(screen.getAllByText('Not installed')).toHaveLength(2)
  })

  it('sets up the chosen vault and moves on', async () => {
    mockApi.get.mockResolvedValue({ choices, configured: '' })
    mockApi.post.mockResolvedValue({ ok: true })
    const p = props('vault')
    show(<StepVault {...p} />)

    await userEvent.click(await screen.findByRole('radio', { name: /1Password/ }))
    await userEvent.click(screen.getByRole('button', { name: 'Use this vault' }))

    await waitFor(() => expect(p.onDone).toHaveBeenCalled())
    expect(mockApi.post).toHaveBeenCalledWith('/api/onboarding/vault', { vault: '1password' })
  })

  it('uses the keychain when nothing else is picked', async () => {
    mockApi.get.mockResolvedValue({ choices, configured: '' })
    mockApi.post.mockResolvedValue({ ok: true })
    show(<StepVault {...props('vault')} />)

    await userEvent.click(await screen.findByRole('button', { name: 'Use this vault' }))
    await waitFor(() => expect(mockApi.post).toHaveBeenCalledWith('/api/onboarding/vault', { vault: 'keychain' }))
  })

  it('shows the error and its next command, and stays on the step', async () => {
    mockApi.get.mockResolvedValue({ choices, configured: '' })
    mockApi.post.mockRejectedValue(
      apiError(409, { code: 'vault_locked', message: 'The vault is locked or you are not signed in.', next: 'keylatch setup vault' }),
    )
    const p = props('vault')
    show(<StepVault {...p} />)

    await userEvent.click(await screen.findByRole('button', { name: 'Use this vault' }))

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The vault is locked or you are not signed in.')
    expect(alert).toHaveTextContent('keylatch setup vault')
    expect(p.onDone).not.toHaveBeenCalled()
  })

  it('can be skipped', async () => {
    mockApi.get.mockResolvedValue({ choices, configured: '' })
    const p = props('vault')
    show(<StepVault {...p} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Skip for now' }))
    expect(p.onSkip).toHaveBeenCalled()
  })

  it('shows a re-run as done and lets the person continue or do it again', async () => {
    mockApi.get.mockResolvedValue({ choices: choices.map((c) => ({ ...c, configured: c.id === 'keychain' })), configured: 'keychain' })
    const p = props('vault', { status: 'done' })
    show(<StepVault {...p} />)

    expect(screen.getByRole('status')).toHaveTextContent(text('vault').done)
    expect(screen.queryByRole('radio')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
    expect(p.onSkip).toHaveBeenCalled()

    await userEvent.click(screen.getByRole('button', { name: 'Do this step again' }))
    expect(await screen.findAllByRole('radio')).toHaveLength(3)
    expect(screen.getByText('In use')).toBeInTheDocument()
  })

  it('shows the failure of an earlier run with its next command', async () => {
    mockApi.get.mockResolvedValue({ choices, configured: '' })
    show(
      <StepVault
        {...props('vault', {
          status: 'failed',
          error: { code: 'keychain_unavailable', message: 'The OS keychain is locked or not available.', next: 'keylatch setup vault' },
        })}
      />,
    )
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The OS keychain is locked or not available.')
    expect(alert).toHaveTextContent('keylatch setup vault')
  })

  it('reports a vault list that cannot be loaded', async () => {
    mockApi.get.mockRejectedValue(apiError(500, 'boom'))
    show(<StepVault {...props('vault')} />)
    expect(await screen.findByRole('alert')).toBeInTheDocument()
  })
})

describe('step 2: connect', () => {
  const results = [
    { slug: 'openrouter', display_name: 'OpenRouter', category: 'llm', fields: [{ name: 'api_key', label: 'API Key', required: true }] },
    { slug: 'github', display_name: 'GitHub', category: 'developer', fields: [{ name: 'api_key', label: 'API Key', required: true }] },
  ]
  const serveSearch = () =>
    mockApi.get.mockImplementation(async (path: string) => {
      const q = new URL(path, 'http://x').searchParams.get('q') ?? ''
      return { query: q, results: results.filter((r) => r.display_name.toLowerCase().includes(q.toLowerCase())) }
    })

  async function pick(name: RegExp, key = KEY) {
    await userEvent.click(await screen.findByRole('button', { name }))
    await userEvent.type(await screen.findByLabelText(/API Key/), key)
  }

  it('searches the catalog as the person types', async () => {
    serveSearch()
    show(<StepConnect {...props('connect')} />)

    expect(await screen.findByRole('button', { name: /OpenRouter/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /GitHub/ })).toBeInTheDocument()

    await userEvent.type(screen.getByRole('searchbox', { name: 'Search providers' }), 'open')
    await waitFor(() => expect(screen.queryByRole('button', { name: /GitHub/ })).not.toBeInTheDocument())
    expect(screen.getByRole('button', { name: /OpenRouter/ })).toBeInTheDocument()
    expect(mockApi.get).toHaveBeenCalledWith('/api/onboarding/connect/search?q=open', expect.anything())
  })

  it('marks required fields as required', async () => {
    serveSearch()
    show(<StepConnect {...props('connect')} />)
    await userEvent.click(await screen.findByRole('button', { name: /OpenRouter/ }))
    const field = await screen.findByLabelText(/API Key/)
    expect(field).toBeRequired()
    expect(field).toHaveAttribute('aria-required', 'true')
  })

  it('says when nothing matches', async () => {
    serveSearch()
    show(<StepConnect {...props('connect')} />)
    await userEvent.type(await screen.findByRole('searchbox', { name: 'Search providers' }), 'zzz')
    expect(await screen.findByText('No providers found')).toBeInTheDocument()
  })

  it('hides the key as it is typed, verifies it and moves on without keeping it', async () => {
    serveSearch()
    mockApi.post.mockResolvedValue({ ok: true, status: 'stored', verify: { status: 'connected' } })
    const p = props('connect')
    show(<StepConnect {...p} />)

    await pick(/OpenRouter/)
    expect(screen.getByLabelText(/API Key/)).toHaveAttribute('type', 'password')
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }))

    await waitFor(() => expect(p.onDone).toHaveBeenCalled())
    expect(mockApi.post).toHaveBeenCalledWith('/api/onboarding/connect', { provider: 'openrouter', fields: { api_key: KEY } })
    expect(document.body.innerHTML).not.toContain(KEY)
  })

  it('keeps Connect disabled until the required field is filled', async () => {
    serveSearch()
    show(<StepConnect {...props('connect')} />)
    await userEvent.click(await screen.findByRole('button', { name: /OpenRouter/ }))
    expect(screen.getByRole('button', { name: 'Connect' })).toBeDisabled()
  })

  it('shows a rejected key with the next command, and clears the key', async () => {
    serveSearch()
    mockApi.post.mockRejectedValue(
      apiError(422, {
        code: 'connect_verify_failed',
        message: 'The provider did not accept the key, so the connection was not saved.',
        next: 'keylatch connection add',
      }),
    )
    const p = props('connect')
    show(<StepConnect {...p} />)

    await pick(/OpenRouter/)
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }))

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('did not accept the key')
    expect(alert).toHaveTextContent('keylatch connection add')
    expect(p.onDone).not.toHaveBeenCalled()
    expect(screen.getByLabelText(/API Key/)).toHaveValue('')
    expect(document.body.innerHTML).not.toContain(KEY)
  })

  it('goes back to the list to choose another provider', async () => {
    serveSearch()
    show(<StepConnect {...props('connect')} />)
    await userEvent.click(await screen.findByRole('button', { name: /GitHub/ }))
    await userEvent.click(screen.getByRole('button', { name: 'Choose another provider' }))
    expect(await screen.findByRole('searchbox', { name: 'Search providers' })).toBeInTheDocument()
  })

  it('says so when the catalog cannot be reached, and tries again on request', async () => {
    mockApi.get.mockRejectedValueOnce(Object.assign(new Error('x'), { status: 0, body: '' }))
    serveSearch()
    show(<StepConnect {...props('connect')} />)
    expect(await screen.findByRole('alert')).toHaveTextContent(/Cannot reach keylatch/)
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByRole('button', { name: /OpenRouter/ })).toBeInTheDocument()
  })

  it('turns a failure that is not from the catalogue into an error with a next command', async () => {
    serveSearch()
    mockApi.post.mockRejectedValue(Object.assign(new Error('x'), { status: 0, body: '' }))
    show(<StepConnect {...props('connect')} />)
    await pick(/OpenRouter/)
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Next:')
    expect(alert).toHaveTextContent('keylatch doctor')
  })

  it('shows a re-run as done', async () => {
    serveSearch()
    show(<StepConnect {...props('connect', { status: 'done' })} />)
    expect(screen.getByRole('status')).toHaveTextContent(text('connect').done)
    expect(screen.queryByRole('searchbox')).not.toBeInTheDocument()
  })
})

describe('step 3: broker', () => {
  const info = { installed: false, available: true, note: '', adopt: 'adopt hint' }

  it('offers the install and leaves the OS prompt to the system', async () => {
    mockApi.get.mockResolvedValue(info)
    let finish: (v: unknown) => void = () => {}
    mockApi.post.mockReturnValue(new Promise((r) => (finish = r)))
    const p = props('broker')
    show(<StepBroker {...p} extras={[]} />)

    await userEvent.click(await screen.findByRole('button', { name: 'Install the broker' }))
    expect(await screen.findByText(/Waiting for your system to ask for permission/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Install the broker' })).toBeDisabled()
    expect(mockApi.post).toHaveBeenCalledWith('/api/onboarding/broker', { install: true })

    finish({ ok: true })
    await waitFor(() => expect(p.onDone).toHaveBeenCalled())
  })

  it('can decline', async () => {
    mockApi.get.mockResolvedValue(info)
    mockApi.post.mockResolvedValue({ ok: true, skipped: true })
    const p = props('broker')
    show(<StepBroker {...p} extras={[]} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Not now' }))
    await waitFor(() => expect(p.onDone).toHaveBeenCalled())
    expect(mockApi.post).toHaveBeenCalledWith('/api/onboarding/broker', { install: false })
  })

  it('shows a dismissed prompt as an error with the command to run by hand', async () => {
    mockApi.get.mockResolvedValue(info)
    mockApi.post.mockRejectedValue(
      apiError(500, { code: 'broker_install_failed', message: 'The system broker could not be installed.', next: 'keylatch setup broker' }),
    )
    show(<StepBroker {...props('broker')} extras={[]} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Install the broker' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('could not be installed')
    expect(alert).toHaveTextContent('keylatch setup broker')
    expect(screen.getByRole('button', { name: 'Install the broker' })).toBeEnabled()
  })

  it('explains in-user mode where the platform cannot run the broker', async () => {
    mockApi.get.mockResolvedValue({ ...info, available: false, note: 'Systemd is not running here. Keylatch runs in in-user mode instead.' })
    const p = props('broker', { status: 'skipped' })
    show(<StepBroker {...p} extras={[]} />)
    expect(await screen.findAllByText(/Systemd is not running here/)).not.toHaveLength(0)
    expect(screen.queryByRole('button', { name: 'Install the broker' })).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
    expect(p.onSkip).toHaveBeenCalled()
  })

  it('renders only the extras the flow returns, whatever they are', async () => {
    mockApi.get.mockResolvedValue(info)
    const { unmount } = show(<StepBroker {...props('broker')} extras={[]} />)
    await screen.findByRole('button', { name: 'Install the broker' })
    expect(screen.queryByRole('list', { name: 'More for this system' })).not.toBeInTheDocument()
    unmount()

    const extra = { id: 'endpoint-security', title: 'Approve the Endpoint Security extension', prompt: 'Install it and approve it.', hint: 'Shows live status.' }
    show(<StepBroker {...props('broker')} extras={[extra, { id: 'other', title: 'Another item', prompt: 'Do this.', hint: 'Because.' }]} />)
    const list = await screen.findByRole('list', { name: 'More for this system' })
    expect(within(list).getAllByRole('listitem')).toHaveLength(2)
    expect(within(list).getByText(extra.title)).toBeInTheDocument()
    expect(within(list).getByText('Another item')).toBeInTheDocument()
  })

  it('shows a re-run with the broker already installed as done', async () => {
    mockApi.get.mockResolvedValue({ ...info, installed: true })
    show(<StepBroker {...props('broker', { status: 'done' })} extras={[]} />)
    expect(screen.getByRole('status')).toHaveTextContent(text('broker').done)
  })
})

describe('step 4: agents', () => {
  const agents = [
    { id: 'claude-code', name: 'Claude Code', present: true, installed: false },
    { id: 'codex', name: 'Codex', present: false, installed: false },
    { id: 'gemini', name: 'Gemini CLI', present: true, installed: true },
  ]

  it('lists the agents as a checklist, checking the ones found and not yet set up', async () => {
    mockApi.get.mockResolvedValue({ agents })
    show(<StepAgents {...props('agents')} />)

    expect(await screen.findByRole('checkbox', { name: /Claude Code/ })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: /Codex/ })).not.toBeChecked()
    expect(screen.getByRole('checkbox', { name: /Gemini CLI/ })).not.toBeChecked()
    expect(screen.getByText('Set up')).toBeInTheDocument()
    expect(screen.getByText('Not found')).toBeInTheDocument()
  })

  it('shows the change as a diff before anything is written, then applies it', async () => {
    mockApi.get.mockResolvedValue({ agents })
    mockApi.post
      .mockResolvedValueOnce({ ok: true, dry_run: true, results: [{ id: 'claude-code', changed: true, written: false, diffs: ['+ guard hook'] }] })
      .mockResolvedValueOnce({ ok: true, dry_run: false, results: [] })
    const p = props('agents')
    show(<StepAgents {...p} />)

    await userEvent.click(await screen.findByRole('button', { name: 'Review changes' }))
    expect(await screen.findByText('+ guard hook')).toBeInTheDocument()
    expect(mockApi.post).toHaveBeenLastCalledWith('/api/onboarding/agents', { agents: ['claude-code'], dry_run: true })
    expect(p.onDone).not.toHaveBeenCalled()

    await userEvent.click(screen.getByRole('button', { name: 'Apply these changes' }))
    await waitFor(() => expect(p.onDone).toHaveBeenCalled())
    expect(mockApi.post).toHaveBeenLastCalledWith('/api/onboarding/agents', { agents: ['claude-code'], dry_run: false })
  })

  it('goes back to review when the checklist changes', async () => {
    mockApi.get.mockResolvedValue({ agents })
    mockApi.post.mockResolvedValue({ ok: true, results: [{ id: 'claude-code', changed: true, written: false, diffs: ['+ x'] }] })
    show(<StepAgents {...props('agents')} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Review changes' }))
    await screen.findByRole('button', { name: 'Apply these changes' })
    await userEvent.click(screen.getByRole('checkbox', { name: /Codex/ }))
    expect(screen.getByRole('button', { name: 'Review changes' })).toBeInTheDocument()
  })

  it('cannot review with nothing checked', async () => {
    mockApi.get.mockResolvedValue({ agents })
    show(<StepAgents {...props('agents')} />)
    await userEvent.click(await screen.findByRole('checkbox', { name: /Claude Code/ }))
    expect(screen.getByRole('button', { name: 'Review changes' })).toBeDisabled()
  })

  it('shows a failed install with its next command', async () => {
    mockApi.get.mockResolvedValue({ agents })
    mockApi.post.mockRejectedValue(
      apiError(500, { code: 'agent_setup_failed', message: "The agent's settings could not be changed.", next: 'keylatch setup agent <name>' }),
    )
    show(<StepAgents {...props('agents')} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Review changes' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('could not be changed')
    expect(alert).toHaveTextContent('keylatch setup agent <name>')
  })

  it('shows a re-run as done', async () => {
    mockApi.get.mockResolvedValue({ agents })
    show(<StepAgents {...props('agents', { status: 'done' })} />)
    expect(screen.getByRole('status')).toHaveTextContent(text('agents').done)
  })
})

describe('step 5: check', () => {
  it('runs the check and shows the summary', async () => {
    mockApi.post.mockResolvedValue({ ok: true, check: { healthy: true, passed: 8, total: 8, problems: [] } })
    show(<StepCheck {...props('check')} />)
    expect(await screen.findByText(text('check').done, { selector: '[role="status"]' })).toBeInTheDocument()
    expect(mockApi.post).toHaveBeenCalledWith('/api/onboarding/check', {})
  })

  it('does not run again when the step is already done', async () => {
    show(<StepCheck {...props('check', { status: 'done' })} />)
    await screen.findByRole('heading', { level: 1, name: text('check').title })
    expect(mockApi.post).not.toHaveBeenCalled()
  })

  it('shows only what failed, with the command that fixes it', async () => {
    mockApi.post.mockResolvedValue({
      ok: false,
      check: { healthy: false, passed: 6, total: 8, problems: [{ name: 'gateway', detail: 'The gateway is not running.', fix: 'keylatch gateway up' }] },
    })
    show(<StepCheck {...props('check')} />)
    expect(await screen.findByText('6 of 8 checks passed.')).toBeInTheDocument()
    const problems = screen.getByRole('list', { name: 'Problems' })
    expect(within(problems).getByText('The gateway is not running.')).toBeInTheDocument()
    expect(within(problems).getByText('keylatch gateway up')).toBeInTheDocument()
  })

  it('runs again on request', async () => {
    mockApi.post.mockResolvedValue({ ok: true, check: { healthy: true, passed: 1, total: 1, problems: [] } })
    show(<StepCheck {...props('check')} />)
    await screen.findByRole('button', { name: 'Check again' })
    await waitFor(() => expect(screen.getByRole('button', { name: 'Check again' })).toBeEnabled())
    await userEvent.click(screen.getByRole('button', { name: 'Check again' }))
    await waitFor(() => expect(mockApi.post).toHaveBeenCalledTimes(2))
  })

  it('shows a failed check as an error with its next command', async () => {
    mockApi.post.mockRejectedValue(apiError(500, { code: 'check_failed', message: 'The check found problems.', next: 'keylatch doctor --fix' }))
    show(<StepCheck {...props('check')} />)
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('keylatch doctor --fix')
  })

  it('continues to the next step', async () => {
    mockApi.post.mockResolvedValue({ ok: true, check: { healthy: true, passed: 1, total: 1, problems: [] } })
    const p = props('check')
    show(<StepCheck {...p} />)
    await waitFor(() => expect(screen.getByRole('button', { name: 'Continue' })).toBeEnabled())
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }))
    expect(p.onDone).toHaveBeenCalled()
  })
})

describe('step 6: try', () => {
  it('sends the test request and shows the redacted response', async () => {
    mockApi.post.mockResolvedValue({ ok: true, provider: 'openrouter', response: 'status: connected\nhttp: 200\nbody: hidden' })
    const p = props('try')
    show(<StepTry {...p} />)

    await userEvent.click(screen.getByRole('button', { name: 'Send test request' }))

    const response = await screen.findByLabelText('Response')
    expect(response).toHaveTextContent('status: connected')
    expect(response).toHaveTextContent('body: hidden')
    expect(mockApi.post).toHaveBeenCalledWith('/api/onboarding/try', {})
    expect(p.onDone).not.toHaveBeenCalled()

    await userEvent.click(screen.getByRole('button', { name: 'Finish' }))
    expect(p.onDone).toHaveBeenCalled()
  })

  it('shows a failed request with its next command', async () => {
    mockApi.post.mockRejectedValue(apiError(502, { code: 'try_failed', message: 'The test request failed.', next: 'keylatch doctor' }))
    show(<StepTry {...props('try')} />)
    await userEvent.click(screen.getByRole('button', { name: 'Send test request' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The test request failed.')
    expect(alert).toHaveTextContent('keylatch doctor')
    expect(screen.getByRole('button', { name: 'Send test request' })).toBeEnabled()
  })

  it('can be skipped', async () => {
    const p = props('try')
    show(<StepTry {...p} />)
    await userEvent.click(screen.getByRole('button', { name: 'Skip for now' }))
    expect(p.onSkip).toHaveBeenCalled()
  })
})
