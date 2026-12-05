import { cleanup, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { FirstRun, StepDone } from './FirstRun'
import { SessionContext, type Session } from '@/lib/session'
import { failApi, onboardingState, serveApi } from '@/test/server'
import { copy } from './onboarding'
import type { OnboardingStatus } from '@/lib/types'

const inSession = (session: Session, ui: React.ReactNode) =>
  render(
    <SessionContext.Provider value={session}>
      <MemoryRouter>{ui}</MemoryRouter>
    </SessionContext.Provider>,
  )

const title = (id: 'vault' | 'connect' | 'broker' | 'agents' | 'check' | 'try') => copy.paths.desktop[id].title

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('FirstRun final step', () => {
  it('offers the token shortcut only to a token-minting session', () => {
    inSession({ scope: 'token-minting', demo: false }, <StepDone />)
    expect(screen.getByRole('button', { name: 'Give an agent a token' })).toBeInTheDocument()
  })

  it.each<Session>([
    { scope: 'setup', demo: false },
    { scope: 'admin', demo: false },
    { scope: 'token-minting', demo: true },
  ])('hides the token shortcut for %o', (session) => {
    inSession(session, <StepDone />)
    expect(screen.queryByRole('button', { name: 'Give an agent a token' })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Go to Dashboard' })).toBeInTheDocument()
  })
})

describe('FirstRun access', () => {
  it.each<Session>([
    { scope: 'status-only', demo: false },
    { scope: 'token-minting', demo: true },
  ])('sends %o to the dashboard', (session) => {
    serveApi()
    inSession(session, <FirstRun />)
    expect(screen.queryByRole('heading', { level: 1, name: title('vault') })).not.toBeInTheDocument()
  })
})

describe('FirstRun', () => {
  const session: Session = { scope: 'token-minting', demo: false }

  it('starts at the vault step with six steps in the progress list', async () => {
    serveApi()
    inSession(session, <FirstRun />)

    expect(await screen.findByRole('heading', { level: 1, name: title('vault') })).toBeInTheDocument()
    const progress = screen.getByRole('list', { name: 'Wizard progress' })
    const items = within(progress).getAllByRole('listitem')
    expect(items).toHaveLength(6)
    expect(items[0]).toHaveAttribute('aria-current', 'step')
    expect(items[0]).toHaveAccessibleName(`Step 1 of 6: ${title('vault')}, pending`)
  })

  it('uses the text of the desktop path for every step', async () => {
    serveApi()
    inSession(session, <FirstRun />)
    expect(await screen.findByText(copy.paths.desktop.vault.prompt)).toBeInTheDocument()
    expect(screen.getByText(copy.paths.desktop.vault.hint)).toBeInTheDocument()
  })

  it('on a re-run opens at the first step that is not done and marks the others done', async () => {
    serveApi({ '/api/onboarding': onboardingState({ vault: 'done', connect: 'done' }) })
    inSession(session, <FirstRun />)

    expect(await screen.findByRole('heading', { level: 1, name: title('broker') })).toBeInTheDocument()
    const items = within(screen.getByRole('list', { name: 'Wizard progress' })).getAllByRole('listitem')
    expect(items[0]).toHaveAccessibleName(/done$/)
    expect(items[1]).toHaveAccessibleName(/done$/)
    expect(items[2]).toHaveAccessibleName(/pending$/)

    // Going back shows the finished step as done, with a way on.
    await userEvent.click(screen.getByRole('button', { name: 'Go back' }))
    await userEvent.click(screen.getByRole('button', { name: 'Go back' }))
    expect(await screen.findByRole('heading', { level: 1, name: title('vault') })).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent(copy.paths.desktop.vault.done)
    expect(screen.getByRole('button', { name: 'Do this step again' })).toBeInTheDocument()
  })

  it('opens on the final screen when every step is done', async () => {
    const all: Record<string, OnboardingStatus> = Object.fromEntries(copy.steps.map((s) => [s, 'done' as const]))
    serveApi({ '/api/onboarding': onboardingState(all) })
    inSession(session, <FirstRun />)
    expect(await screen.findByRole('heading', { name: "You're all set!" })).toBeInTheDocument()
  })

  it('walks the six steps and ends on the final screen', async () => {
    const statuses: Record<string, OnboardingStatus> = {}
    const done = (id: string) => () => {
      statuses[id] = 'done'
    }
    const effects: Record<string, () => void> = {
      '/api/onboarding/vault': done('vault'),
      '/api/onboarding/connect': done('connect'),
      '/api/onboarding/broker': done('broker'),
      '/api/onboarding/agents': done('agents'),
      '/api/onboarding/check': done('check'),
      '/api/onboarding/try': done('try'),
    }
    const stub = serveApi()
    const base = stub.getMockImplementation()!
    stub.mockImplementation(async (input, init) => {
      const path = String(input).split('?')[0]
      if (path === '/api/onboarding' && init?.method !== 'POST') {
        return new Response(JSON.stringify(onboardingState(statuses)), { status: 200, headers: { 'Content-Type': 'application/json' } })
      }
      if (init?.method === 'POST' && !String(init.body).includes('dry_run":true')) effects[path]?.()
      return base(input, init)
    })
    const user = userEvent.setup()
    inSession(session, <FirstRun />)

    await screen.findByRole('heading', { level: 1, name: title('vault') })
    await user.click(await screen.findByRole('button', { name: 'Use this vault' }))

    await screen.findByRole('heading', { level: 1, name: title('connect') })
    await user.click(await screen.findByRole('button', { name: /OpenRouter/ }))
    await user.type(await screen.findByLabelText(/API Key/), 'test-key-value')
    await user.click(screen.getByRole('button', { name: 'Connect' }))

    await screen.findByRole('heading', { level: 1, name: title('broker') })
    await user.click(await screen.findByRole('button', { name: 'Install the broker' }))

    await screen.findByRole('heading', { level: 1, name: title('agents') })
    await user.click(await screen.findByRole('button', { name: 'Review changes' }))
    await user.click(await screen.findByRole('button', { name: 'Apply these changes' }))

    await screen.findByRole('heading', { level: 1, name: title('check') })
    await waitFor(() => expect(screen.getByRole('button', { name: 'Continue' })).toBeEnabled())
    await user.click(screen.getByRole('button', { name: 'Continue' }))

    await screen.findByRole('heading', { level: 1, name: title('try') })
    await user.click(screen.getByRole('button', { name: 'Send test request' }))
    expect(await screen.findByLabelText('Response')).toHaveTextContent('body: hidden')
    await user.click(screen.getByRole('button', { name: 'Finish' }))

    expect(await screen.findByRole('heading', { name: "You're all set!" })).toBeInTheDocument()
    expect(statuses).toMatchObject({ vault: 'done', connect: 'done', broker: 'done', agents: 'done', check: 'done', try: 'done' })
  })

  it('shows an extra only when the flow returns one, and not otherwise', async () => {
    const extra = { id: 'endpoint-security', title: 'Approve the Endpoint Security extension', prompt: 'Install the extension.', hint: 'Live status.' }
    serveApi({ '/api/onboarding': onboardingState({ vault: 'done', connect: 'done' }, [extra]) })
    inSession(session, <FirstRun />)
    expect(await screen.findByText(extra.title)).toBeInTheDocument()
    cleanup()

    serveApi({ '/api/onboarding': onboardingState({ vault: 'done', connect: 'done' }) })
    inSession(session, <FirstRun />)
    await screen.findByRole('heading', { level: 1, name: title('broker') })
    expect(screen.queryByText(extra.title)).not.toBeInTheDocument()
    expect(screen.queryByText(/Endpoint Security/)).not.toBeInTheDocument()
  })

  it('shows a failed load with a retry, not an empty wizard', async () => {
    failApi({ name: '500', status: 500 })
    inSession(session, <FirstRun />)
    expect(await screen.findByRole('alert')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument()
    expect(screen.queryByRole('heading', { level: 1, name: title('vault') })).not.toBeInTheDocument()
  })
})
