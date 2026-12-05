import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { SessionContext } from '@/lib/session'
import { serveApi } from '@/test/server'
import { Dashboard } from '../Dashboard'
import { Settings } from '../Settings'
import { AppShell } from '@/components/AppShell'
import { TABBABLE, tabCycle, tabTo } from '@/test/keyboard'
import { FirstRun } from './FirstRun'

const headingFocused = (name: string) => () =>
  expect(screen.getByRole('heading', { level: 1, name })).toHaveFocus()

function renderWizard() {
  return render(
    <SessionContext.Provider value={{ scope: 'token-minting', demo: false }}>
      <MemoryRouter initialEntries={['/first-run']}>
        <Routes>
          <Route path="/first-run/*" element={<FirstRun />} />
          <Route path="/" element={<h1>Dashboard page</h1>} />
        </Routes>
      </MemoryRouter>
    </SessionContext.Provider>,
  )
}

beforeEach(() => {
  serveApi({
    '/api/gateway/start': { running: true, address: '127.0.0.1:7878', url: 'http://127.0.0.1:7878', active_tokens: 0 },
  })
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('first-run wizard with the keyboard only', () => {
  it('completes from the welcome step to the dashboard', async () => {
    const user = userEvent.setup()
    renderWizard()

    // Step 1: Welcome.
    await tabTo(user, 'Get Started', () => screen.queryByRole('button', { name: 'Get Started' }))
    await user.keyboard('{Enter}')

    // Step 2: the heading takes focus, then the backend list is reachable.
    await waitFor(headingFocused('Choose a Credential Backend'))
    const local = await screen.findByRole('button', { name: /Local File/ })
    await tabTo(user, 'Local File', () => local)
    // The backend that is not installed is not a dead stop: it is skipped, not trapped on.
    expect(screen.getByRole('button', { name: /1Password CLI/ })).toBeDisabled()
    await user.keyboard('{Enter}')

    // Step 3: pick a provider, then enter a key.
    await waitFor(headingFocused('Connect a Provider'))
    await tabTo(user, 'search', () => screen.queryByRole('searchbox', { name: 'Search providers' }))
    await user.keyboard('open')
    const openrouter = await screen.findByRole('button', { name: /OpenRouter/ })
    expect(screen.queryByRole('button', { name: /GitHub/ })).not.toBeInTheDocument()
    await tabTo(user, 'OpenRouter', () => openrouter)
    await user.keyboard('{Enter}')
    await waitFor(headingFocused('Connect OpenRouter'))
    await tabTo(user, 'API key', () => screen.queryByLabelText(/API Key/))
    await user.keyboard('test-key-value')
    await tabTo(user, 'Connect', () => screen.queryByRole('button', { name: 'Connect' }))
    await user.keyboard(' ')

    // Step 4: start the gateway with Space.
    await waitFor(headingFocused('Start the gateway'))
    const start = await screen.findByRole('button', { name: 'Start gateway' })
    await tabTo(user, 'Start gateway', () => start)
    await user.keyboard(' ')

    // Step 5: Done. Both shortcuts are reachable; Enter on the dashboard link leaves the wizard.
    await waitFor(headingFocused("You're all set!"))
    await tabTo(user, 'Give an agent a token', () => screen.queryByRole('button', { name: 'Give an agent a token' }))
    await tabTo(user, 'Go to Dashboard', () => screen.queryByRole('button', { name: 'Go to Dashboard' }))
    await user.keyboard('{Enter}')
    expect(await screen.findByRole('heading', { name: 'Dashboard page' })).toBeInTheDocument()
  })

  it('goes back with Shift+Tab and Enter, and the earlier step takes focus', async () => {
    const user = userEvent.setup()
    renderWizard()
    await tabTo(user, 'Get Started', () => screen.queryByRole('button', { name: 'Get Started' }))
    await user.keyboard('{Enter}')
    await waitFor(headingFocused('Choose a Credential Backend'))

    // From the heading, Shift+Tab walks back up to the header's Back button.
    await tabTo(user, 'Go back', () => screen.queryByRole('button', { name: 'Go back' }))
    await user.keyboard('{Enter}')
    await waitFor(headingFocused('Welcome to Keylatch'))
    expect(screen.queryByRole('button', { name: 'Go back' })).not.toBeInTheDocument()
  })

  it('has no focus trap and leaves no control unreachable on any step, using only the keyboard', async () => {
    const user = userEvent.setup()
    renderWizard()

    const check = async () => {
      const expected = Array.from(document.querySelectorAll<HTMLElement>(TABBABLE)).filter(
        (el) => el.tabIndex >= 0,
      )
      const { seen, left } = await tabCycle(user)
      expect(left, 'focus stayed inside the page past every control').toBe(true)
      expect(new Set(seen)).toEqual(new Set(expected))
      // Shift+Tab leaves the first control rather than stopping on it.
      await user.tab({ shift: true })
      expect(document.activeElement).not.toBe(seen[0])
    }

    await check()
    await tabTo(user, 'Get Started', () => screen.queryByRole('button', { name: 'Get Started' }))
    await user.keyboard('{Enter}')
    const local = await screen.findByRole('button', { name: /Local File/ })
    await check()
    await tabTo(user, 'Local File', () => local)
    await user.keyboard('{Enter}')
    const openrouter = await screen.findByRole('button', { name: /OpenRouter/ })
    await check()
    await tabTo(user, 'OpenRouter', () => openrouter)
    await user.keyboard('{Enter}')
    await screen.findByLabelText(/API Key/)
    await check()
  })
})

describe('the add-provider sheet with the keyboard only', () => {
  it('holds focus while it is open and gives it back on Escape', async () => {
    const user = userEvent.setup()
    document.cookie = 'kl_csrf=test-csrf'
    render(
      <SessionContext.Provider value={{ scope: 'token-minting', demo: false }}>
        <MemoryRouter>
          <AppShell scope="token-minting">
            <Dashboard />
          </AppShell>
        </MemoryRouter>
      </SessionContext.Provider>,
    )
    const trigger = await screen.findByRole('button', { name: 'Add connection' })
    await tabTo(user, 'Add connection', () => trigger, 30)
    await user.keyboard('{Enter}')

    const sheet = await screen.findByRole('dialog')
    await screen.findByRole('button', { name: 'Select OpenRouter' })

    // Focus is inside the sheet, and Tab and Shift+Tab never leave it, however long they run.
    expect(sheet).toContainElement(document.activeElement as HTMLElement)
    const visited = new Set<Element>()
    for (let i = 0; i < 12; i++) {
      await user.tab()
      expect(sheet).toContainElement(document.activeElement as HTMLElement)
      visited.add(document.activeElement as Element)
    }
    for (let i = 0; i < 6; i++) {
      await user.tab({ shift: true })
      expect(sheet).toContainElement(document.activeElement as HTMLElement)
    }
    // Every control in the sheet takes focus: the focus wraps and reaches all of them.
    const inside = Array.from(sheet.querySelectorAll<HTMLElement>(TABBABLE)).filter((el) => el.tabIndex >= 0)
    for (const el of inside) expect(visited.has(el), el.outerHTML.slice(0, 80)).toBe(true)

    // Escape closes it, and focus goes back to the button that opened it.
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    await waitFor(() => expect(trigger).toHaveFocus())
  })
})

describe('a radio group with the keyboard', () => {
  it('moves with the arrow keys and saves the choice', async () => {
    const user = userEvent.setup()
    const fetchStub = serveApi()
    render(
      <SessionContext.Provider value={{ scope: 'token-minting', demo: false }}>
        <MemoryRouter>
          <Settings />
        </MemoryRouter>
      </SessionContext.Provider>,
    )
    const prompt = await screen.findByRole('radio', { name: /Prompt/ })
    await tabTo(user, 'the approval policy group', () => prompt, 20)
    expect(prompt).toBeChecked()

    // Hold the key until focus has moved, as a real key press does: the group selects on arrow-key focus.
    await user.keyboard('{ArrowDown>}')
    await waitFor(() => expect(screen.getByRole('radio', { name: /First run/ })).toHaveFocus())
    await user.keyboard('{/ArrowDown}')
    await waitFor(() => {
      const put = fetchStub.mock.calls.find(([, init]) => (init as RequestInit | undefined)?.method === 'PUT')
      expect(put && JSON.parse(String((put[1] as RequestInit).body))).toEqual({ approval_policy: 'first-run' })
    })
  })
})
