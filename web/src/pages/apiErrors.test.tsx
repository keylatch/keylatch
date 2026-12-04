import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ReactElement } from 'react'
import App from '@/App'
import { SessionContext, type Session } from '@/lib/session'
import { FAILURES, failApi, serveApi, type Failure } from '@/test/server'
import { expectNoViolations } from '@/test/axe'
import { Dashboard } from './Dashboard'
import { Connections } from './Connections'
import { ApprovalInbox } from './ApprovalInbox'
import { Gateway } from './Gateway'
import { Tokens } from './Tokens'
import { AgentSetup } from './AgentSetup'
import { Settings } from './Settings'
import { Diagnostics } from './Diagnostics'
import { StepBackend } from './wizard/StepBackend'
import { StepConnect } from './wizard/StepConnect'
import { StepGateway } from './wizard/StepGateway'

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
  '500': /gateway or daemon failed/,
  network: /Cannot reach keylatch/,
}

/** Whether Retry is offered: it helps for a failed server and a lost connection, not for 401 or 403. */
const RETRY: Record<string, boolean> = { '401': false, '403': false, '500': true, network: true }

interface Case {
  name: string
  page: () => ReactElement
  /** What the page shows when it has data, or when it has found the list empty. None of it may appear on a failure. */
  absent: (string | RegExp)[]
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
  { name: 'Wizard: backend', page: () => <StepBackend onNext={() => {}} />, absent: [/No vault backend/, /Local File/] },
  { name: 'Wizard: provider', page: () => <StepConnect backend="file" onSuccess={() => {}} />, absent: [/No providers/, /OpenRouter/] },
  { name: 'Wizard: gateway', page: () => <StepGateway onSuccess={() => {}} />, absent: ['Stopped', 'Start gateway', /is running on/] },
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
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})

describe('an empty answer is not an error', () => {
  it('Dashboard shows the empty state and no error', async () => {
    serveApi({ '/api/connections': { connections: [] }, '/api/approvals': { approvals: [] } })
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
