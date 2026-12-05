import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ReactElement } from 'react'
import App from '@/App'
import { SessionContext, type Session } from '@/lib/session'
import { FAILURES, failApi, serveApi, serveApiWithFailures, type Failure } from '@/test/server'
import { expectNoViolations } from '@/test/axe'
import { Dashboard } from './Dashboard'
import { Connections } from './Connections'
import { ApprovalInbox } from './ApprovalInbox'
import { Gateway } from './Gateway'
import { Tokens } from './Tokens'
import { AgentSetup } from './AgentSetup'
import { Settings } from './Settings'
import { Diagnostics } from './Diagnostics'
import { StepAgents } from './wizard/StepAgents'
import { StepBroker } from './wizard/StepBroker'
import { StepConnect } from './wizard/StepConnect'
import { StepVault } from './wizard/StepVault'
import { copy } from './wizard/onboarding'
import type { OnboardingStepId } from '@/lib/types'

class FakeEventSource {
  onopen: (() => void) | null = null
  onerror: (() => void) | null = null
  addEventListener() {}
  close() {}
}

const session: Session = { scope: 'token-minting', demo: false }

/** What a person reads for each failure. Each one is a different sentence. */
const MESSAGE: Record<string, RegExp> = {
  '401': /session has expired, or you are not signed in/,
  '403': /not allowed to do that/,
  '404': /does not offer this/,
  '500': /gateway or daemon failed/,
  network: /Cannot reach keylatch/,
}

/** Whether Retry is offered: it helps for a failed server and a lost connection, not for 401, 403 or 404. */
const RETRY: Record<string, boolean> = { '401': false, '403': false, '404': false, '500': true, network: true }

interface Case {
  name: string
  page: () => ReactElement
  /** What the page shows when it has data, or when it has found the list empty. None of it may appear on a failure. */
  absent: (string | RegExp)[]
}

function stepProps(id: OnboardingStepId) {
  return {
    step: { id, status: 'pending' as const, title: copy.paths.desktop[id].title },
    text: copy.paths.desktop[id],
    onDone: () => {},
    onSkip: () => {},
    focusHeading: false,
  }
}

const CASES: Case[] = [
  { name: 'Dashboard', page: () => <Dashboard />, absent: [/No connections yet/, 'Add connection', /Readiness|Ready for agents/] },
  { name: 'Connections', page: () => <Connections />, absent: [/No providers connected yet/, '+ Add Provider'] },
  { name: 'Approvals', page: () => <ApprovalInbox />, absent: [/No pending approvals/, 'Approve'] },
  { name: 'Gateway', page: () => <Gateway />, absent: ['Stopped', 'Running', 'Start gateway', /No backend is chosen yet/] },
  { name: 'Tokens', page: () => <Tokens />, absent: [/No active tokens/, 'Issue token', /No provider is connected yet/] },
  { name: 'Agent Setup', page: () => <AgentSetup />, absent: [/No connections yet/, /keylatch run github/] },
  { name: 'Settings', page: () => <Settings />, absent: ['Operating mode', 'Approval policy', 'Danger zone'] },
  { name: 'Diagnostics', page: () => <Diagnostics />, absent: [/No checks returned/, /All checks passed|Warnings detected/] },
  { name: 'Wizard: vault', page: () => <StepVault {...stepProps('vault')} />, absent: ['Use this vault', 'Skip for now'] },
  { name: 'Wizard: provider', page: () => <StepConnect {...stepProps('connect')} />, absent: [/No providers/, /OpenRouter/] },
  { name: 'Wizard: broker', page: () => <StepBroker {...stepProps('broker')} extras={[]} />, absent: ['Install the broker', 'Not now'] },
  { name: 'Wizard: agents', page: () => <StepAgents {...stepProps('agents')} />, absent: [/Claude Code/, 'Review changes'] },
]

function show(page: ReactElement) {
  return render(
    <SessionContext.Provider value={session}>
      <MemoryRouter>{page}</MemoryRouter>
    </SessionContext.Provider>,
  )
}

beforeEach(() => {
  vi.stubGlobal('EventSource', FakeEventSource)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe.each(CASES)('$name: a failed API call', ({ page, absent }) => {
  it.each(FAILURES)('says what happened for $name and shows no data', async (failure: Failure) => {
    failApi(failure)
    show(page())

    const alerts = await screen.findAllByRole('alert')
    await waitFor(() => expect(alerts.some((a) => MESSAGE[failure.name].test(a.textContent ?? ''))).toBe(true))
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
    for (const text of absent) expect(screen.queryByText(text)).not.toBeInTheDocument()
    for (const text of absent) expect(screen.queryByRole('button', { name: text })).not.toBeInTheDocument()

    // The four failures read differently from one another.
    const others = Object.entries(MESSAGE).filter(([name]) => name !== failure.name)
    for (const [, pattern] of others) {
      expect(alerts.some((a) => pattern.test(a.textContent ?? ''))).toBe(false)
    }

    const retry = screen.queryAllByRole('button', { name: 'Retry' })
    expect(retry.length > 0).toBe(RETRY[failure.name])
  })

  it('has no axe violations in its error state', async () => {
    failApi({ name: '500', status: 500 })
    show(<main>{page()}</main>)
    await screen.findAllByRole('alert')
    await expectNoViolations()
  })
})

describe('retrying after a failure', () => {
  it('loads the page once the server answers again', async () => {
    failApi({ name: '500', status: 500 })
    show(<Dashboard />)
    await screen.findByRole('alert')

    serveApi()
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))

    expect(await screen.findByRole('heading', { name: 'Connections' })).toBeInTheDocument()
    expect(screen.queryByText(/Could not load the dashboard/)).not.toBeInTheDocument()
    // The pending approval from the server is now shown, read from the bare array it sends.
    expect(screen.getByText(/1 pending approval require attention/)).toBeInTheDocument()
  })
})

describe('an empty answer is not an error', () => {
  it('Dashboard shows the empty state and no error', async () => {
    serveApi({ '/api/connections': { connections: [] }, '/api/approvals': [] })
    show(<Dashboard />)
    expect(await screen.findByText('No connections yet')).toBeInTheDocument()
    expect(screen.queryByText(/Could not/)).not.toBeInTheDocument()
  })

  it('Tokens shows the empty state and no error', async () => {
    serveApi({ '/api/gateway/tokens': { tokens: [] } })
    show(<Tokens />)
    expect(await screen.findByText('No active tokens')).toBeInTheDocument()
    expect(screen.queryByText(/Could not/)).not.toBeInTheDocument()
  })

  it('Diagnostics shows the empty state and no error', async () => {
    serveApi({ '/api/doctor': { exit: 0, healthy: true, warnings: false, version: '1', platform: 'linux', sections: [], checks: [] } })
    show(<Diagnostics />)
    expect(await screen.findByText('No checks returned')).toBeInTheDocument()
    expect(screen.queryByText(/Could not/)).not.toBeInTheDocument()
  })
})

describe('the session read at start-up', () => {
  it.each(FAILURES)('App says what happened for $name and shows no page', async (failure: Failure) => {
    failApi(failure)
    render(<App />)
    const alert = await screen.findByRole('alert')
    expect(alert.textContent ?? '').toMatch(MESSAGE[failure.name])
    expect(screen.queryByRole('link', { name: 'Connections' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Retry' }) !== null).toBe(RETRY[failure.name])
  })
})

describe('a partial outage fails closed', () => {
  const down500 = { name: '500', status: 500 }

  it('Dashboard shows the error, not the connections that did load, when approvals fail', async () => {
    serveApiWithFailures({ '/api/approvals': down500 })
    show(<Dashboard />)
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(MESSAGE['500'])
    expect(screen.queryByLabelText('Connections')).not.toBeInTheDocument()
    expect(screen.queryByText('No connections yet')).not.toBeInTheDocument()
    expect(screen.queryByText('github')).not.toBeInTheDocument()
  })

  it('Dashboard shows the error when connections fail and approvals load', async () => {
    serveApiWithFailures({ '/api/connections': { name: 'network' } })
    show(<Dashboard />)
    expect(await screen.findByRole('alert')).toHaveTextContent(MESSAGE.network)
    expect(screen.queryByText(/pending approval/)).not.toBeInTheDocument()
  })

  it('Tokens shows the error when the capability list fails and the token list loads', async () => {
    serveApiWithFailures({ '/api/gateway/capabilities': down500 })
    show(<Tokens />)
    expect(await screen.findByRole('alert')).toHaveTextContent(MESSAGE['500'])
    expect(screen.queryByText('claude-code')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Issue token' })).not.toBeInTheDocument()
  })

  it('Gateway shows each card on its own: a failed backend does not hide the gateway status', async () => {
    serveApiWithFailures({ '/v1/backends': { name: '403', status: 403 } })
    show(<Gateway />)
    expect(await screen.findByText('Stopped')).toBeInTheDocument()
    const alerts = await screen.findAllByRole('alert')
    expect(alerts.some((a) => MESSAGE['403'].test(a.textContent ?? ''))).toBe(true)
    expect(screen.queryByText('Local File (encrypted)')).not.toBeInTheDocument()
  })

  it('Settings keeps the settings and says only the password-manager check failed', async () => {
    serveApiWithFailures(
      { '/api/password-managers': down500 },
      { '/api/settings': { approval_ttl_seconds: 60, approval_ttl_max_seconds: 3600, advanced_mode: true, operating_mode: 'standard', experimental: false, approval_policy: 'prompt', active_backend: 'file' } },
    )
    show(<Settings />)
    expect(await screen.findByText('Operating mode')).toBeInTheDocument()
    const alert = await screen.findByText(/Could not check the password managers/)
    expect(alert.closest('[role="alert"]')).toHaveTextContent(MESSAGE['500'])
    // No manager is shown as "not installed" when the answer never came.
    expect(screen.queryByText(/Not installed/)).not.toBeInTheDocument()
    expect(screen.queryByText(/Detected/)).not.toBeInTheDocument()
  })

  it('Settings shows nothing of the page when the settings themselves fail', async () => {
    serveApiWithFailures({ '/api/settings': { name: '401', status: 401 } })
    show(<Settings />)
    expect(await screen.findByRole('alert')).toHaveTextContent(MESSAGE['401'])
    expect(screen.queryByText('Operating mode')).not.toBeInTheDocument()
  })
})
