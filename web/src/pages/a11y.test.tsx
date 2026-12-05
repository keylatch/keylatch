import { render, screen, waitFor, cleanup } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, it, vi } from 'vitest'
import type { ReactElement } from 'react'
import App from '@/App'
import { AppShell } from '@/components/AppShell'
import { SessionContext, type Session } from '@/lib/session'
import { onboardingState, serveApi } from '@/test/server'
import { expectNoViolations } from '@/test/axe'
import { Dashboard } from './Dashboard'
import { Connections } from './Connections'
import { ApprovalInbox } from './ApprovalInbox'
import { Gateway } from './Gateway'
import { Tokens } from './Tokens'
import { AgentSetup } from './AgentSetup'
import { Settings } from './Settings'
import { Diagnostics } from './Diagnostics'
import { FirstRun } from './wizard/FirstRun'

class FakeEventSource {
  onopen: (() => void) | null = null
  onerror: (() => void) | null = null
  addEventListener() {}
  close() {}
}

const session: Session = { scope: 'token-minting', demo: false }

function inShell(page: ReactElement, route = '/') {
  return render(
    <SessionContext.Provider value={session}>
      <MemoryRouter initialEntries={[route]}>
        <AppShell scope={session.scope}>{page}</AppShell>
      </MemoryRouter>
    </SessionContext.Provider>,
  )
}

beforeEach(() => {
  serveApi()
  vi.stubGlobal('EventSource', FakeEventSource)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('accessibility: no axe violations', () => {
  it('Dashboard', async () => {
    inShell(<Dashboard />)
    await screen.findByRole('heading', { name: 'Connections' })
    await expectNoViolations()
  })

  it('Dashboard with the add-provider sheet open', async () => {
    inShell(<Dashboard />)
    await userEvent.click(await screen.findByRole('button', { name: 'Add connection' }))
    await screen.findByRole('button', { name: 'Select OpenRouter' })
    await expectNoViolations()
  })

  it('add-provider sheet: credential fields', async () => {
    inShell(<Dashboard />)
    await userEvent.click(await screen.findByRole('button', { name: 'Add connection' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Select OpenRouter' }))
    await screen.findByLabelText(/API Key/)
    await expectNoViolations()
  })

  it('add-provider sheet: custom provider form', async () => {
    inShell(<Dashboard />)
    await userEvent.click(await screen.findByRole('button', { name: 'Add connection' }))
    await userEvent.click(await screen.findByRole('button', { name: /Custom provider/ }))
    await screen.findByLabelText(/Slug/)
    await expectNoViolations()
  })

  it('Connections', async () => {
    inShell(<Connections />, '/connections')
    await screen.findByRole('list', { name: 'Connected providers' })
    await expectNoViolations()
  })

  it('Connections with the edit panel open', async () => {
    inShell(<Connections />, '/connections')
    await userEvent.click(await screen.findByRole('button', { name: 'Actions for github' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Edit' }))
    await screen.findByText('Edit Connection')
    await expectNoViolations()
  })

  it('Connections with the delete confirmation open', async () => {
    inShell(<Connections />, '/connections')
    await userEvent.click(await screen.findByRole('button', { name: 'Actions for github' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Delete' }))
    await screen.findByText('Delete Provider')
    await expectNoViolations()
  })

  it('Status-only home', async () => {
    serveApi({ '/api/status': { ok: true, scope: 'status-only', demo: false } })
    render(<App />)
    await screen.findByRole('heading', { name: 'Status' })
    await expectNoViolations()
  })

  it('Approvals', async () => {
    inShell(<ApprovalInbox />, '/approvals')
    await screen.findByLabelText('Requested operation')
    await expectNoViolations()
  })

  it('Gateway', async () => {
    inShell(<Gateway />, '/gateway')
    await screen.findByText('Local File (encrypted)')
    await screen.findByText('Stopped')
    await expectNoViolations()
  })

  it('Tokens', async () => {
    inShell(<Tokens />, '/tokens')
    await screen.findByRole('button', { name: 'Revoke token for claude-code' })
    await expectNoViolations()
  })

  it('Agent Setup', async () => {
    inShell(<AgentSetup />, '/agent')
    await screen.findByText(/keylatch run github/)
    await expectNoViolations()
  })

  it('Settings', async () => {
    inShell(<Settings />, '/settings')
    await screen.findByText('Operating mode')
    await expectNoViolations()
  })

  it('Settings with advanced mode on', async () => {
    serveApi({ '/api/settings': { ...(await (await fetch('/api/settings')).json()), advanced_mode: true } })
    inShell(<Settings />, '/settings')
    await screen.findByText('Credential backend')
    await screen.findByText('Credential reference sources')
    await waitFor(() => expect(screen.queryByText(/Checking the password managers/)).toBeNull())
    await expectNoViolations()
  })

  it('Diagnostics', async () => {
    inShell(<Diagnostics />, '/diagnostics')
    await screen.findByText('slow to answer')
    await expectNoViolations()
  })
})

describe('accessibility: first-run wizard steps', () => {
  const next = async (name: string | RegExp) => userEvent.click(await screen.findByRole('button', { name }))

  it('every step', async () => {
    serveApi()
    render(
      <SessionContext.Provider value={session}>
        <MemoryRouter>
          <FirstRun />
        </MemoryRouter>
      </SessionContext.Provider>,
    )

    await screen.findByRole('heading', { name: 'Choose a vault' })
    await screen.findByRole('radio', { name: /OS keychain/ })
    await expectNoViolations()

    await next('Use this vault')
    await screen.findByRole('heading', { name: 'Connect a provider' })
    await screen.findByRole('button', { name: /OpenRouter/ })
    await expectNoViolations()

    await next(/OpenRouter/)
    await screen.findByLabelText(/API Key/)
    await expectNoViolations()

    await userEvent.type(screen.getByLabelText(/API Key/), 'test-key-value')
    await next('Connect')

    await screen.findByRole('heading', { name: 'Install the system broker' })
    await screen.findByRole('button', { name: 'Install the broker' })
    await expectNoViolations()

    await next('Install the broker')
    await screen.findByRole('heading', { name: 'Set up your agents' })
    await screen.findByRole('checkbox', { name: /Claude Code/ })
    await expectNoViolations()

    await next('Review changes')
    await screen.findByText('+ guard hook')
    await expectNoViolations()

    await next('Apply these changes')
    await screen.findByRole('heading', { name: 'Check your setup' })
    await waitFor(() => expect(screen.getByRole('button', { name: 'Continue' })).toBeEnabled())
    await expectNoViolations()

    await next('Continue')
    await screen.findByRole('heading', { name: 'Try it' })
    await expectNoViolations()

    await next('Send test request')
    await screen.findByLabelText('Response')
    await expectNoViolations()

    await next('Finish')
    await screen.findByRole('heading', { name: "You're all set!" })
    await expectNoViolations()
  })

  it('a step that is done and one that failed', async () => {
    serveApi({
      '/api/onboarding': {
        ...onboardingState({ vault: 'done' }),
        steps: onboardingState({ vault: 'done' }).steps.map((s) =>
          s.id === 'connect'
            ? { ...s, status: 'failed', error: { code: 'connect_verify_failed', message: 'The provider did not accept the key.', next: 'keylatch connection add' } }
            : s,
        ),
      },
    })
    render(
      <SessionContext.Provider value={session}>
        <MemoryRouter>
          <FirstRun />
        </MemoryRouter>
      </SessionContext.Provider>,
    )
    await screen.findByRole('alert')
    await screen.findByRole('button', { name: /OpenRouter/ })
    await expectNoViolations()

    await next('Go back')
    await screen.findByRole('status')
    await expectNoViolations()
  })
})

describe('the harness itself', () => {
  it('fails on a real violation, so a pass means something', async () => {
    const { container } = render(
      <main>
        <button type="button" />
        <img src="x.png" />
        <input />
      </main>,
    )
    await expect(expectNoViolations(container)).rejects.toThrow(/button-name|image-alt|label|violations/i)
  })

  it('passes a page that has none', async () => {
    const { container } = render(
      <main>
        <h1>Title</h1>
        <button type="button">Save</button>
      </main>,
    )
    await expectNoViolations(container)
  })
})
