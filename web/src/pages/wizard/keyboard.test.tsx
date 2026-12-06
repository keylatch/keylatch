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
  serveApi()
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('first-run wizard with the keyboard only', () => {
  it('completes the six steps and leaves for the dashboard', async () => {
    const user = userEvent.setup()
    renderWizard()

    // Step 1: the three vaults are one radio group; the arrow keys move through it.
    const keychain = await screen.findByRole('radio', { name: /OS keychain/ })
    await tabTo(user, 'the vault choice', () => keychain)
    expect(keychain).toBeChecked()
    await user.keyboard('{ArrowDown}')
    expect(screen.getByRole('radio', { name: /1Password/ })).toBeChecked()
    await user.keyboard('{ArrowUp}')
    expect(keychain).toBeChecked()
    await tabTo(user, 'Use this vault', () => screen.queryByRole('button', { name: 'Use this vault' }))
    await user.keyboard('{Enter}')

    // Step 2: search, pick a provider, type the key (the field takes focus), connect with Space.
    await waitFor(headingFocused('Connect a provider'))
    await tabTo(user, 'search', () => screen.queryByRole('searchbox', { name: 'Search providers' }))
    await user.keyboard('open')
    const openrouter = await screen.findByRole('button', { name: /OpenRouter/ })
    await waitFor(() => expect(screen.queryByRole('button', { name: /GitHub/ })).not.toBeInTheDocument())
    await tabTo(user, 'OpenRouter', () => openrouter)
    await user.keyboard('{Enter}')
    const key = await screen.findByLabelText(/API Key/)
    await waitFor(() => expect(key).toHaveFocus())
    await user.keyboard('test-key-value')
    await tabTo(user, 'Connect', () => screen.queryByRole('button', { name: 'Connect' }))
    await user.keyboard(' ')

    // Step 3: install the broker.
    await waitFor(headingFocused('Install the system broker'))
    await tabTo(user, 'Install the broker', () => screen.queryByRole('button', { name: 'Install the broker' }))
    await user.keyboard('{Enter}')

    // Step 4: the checklist, then review and apply.
    await waitFor(headingFocused('Set up your agents'))
    const claude = await screen.findByRole('checkbox', { name: /Claude Code/ })
    await tabTo(user, 'the Claude Code checkbox', () => claude)
    await user.keyboard(' ')
    expect(claude).not.toBeChecked()
    await user.keyboard(' ')
    expect(claude).toBeChecked()
    await tabTo(user, 'Review changes', () => screen.queryByRole('button', { name: 'Review changes' }))
    await user.keyboard('{Enter}')
    const apply = await screen.findByRole('button', { name: 'Apply these changes' })
    await tabTo(user, 'Apply these changes', () => apply)
    await user.keyboard('{Enter}')

    // Step 5: the check runs by itself; continue.
    await waitFor(headingFocused('Check your setup'))
    const next = await screen.findByRole('button', { name: 'Continue' })
    await waitFor(() => expect(next).toBeEnabled())
    await tabTo(user, 'Continue', () => next)
    await user.keyboard('{Enter}')

    // Step 6: send the test request, then finish.
    await waitFor(headingFocused('Try it'))
    await tabTo(user, 'Send test request', () => screen.queryByRole('button', { name: 'Send test request' }))
    await user.keyboard('{Enter}')
    const finish = await screen.findByRole('button', { name: 'Finish' })
    await tabTo(user, 'Finish', () => finish)
    await user.keyboard('{Enter}')

    // Done: both shortcuts are reachable; Enter on the dashboard button leaves the wizard.
    await waitFor(headingFocused("You're all set!"))
    await tabTo(user, 'Give an agent a token', () => screen.queryByRole('button', { name: 'Give an agent a token' }))
    await tabTo(user, 'Go to Dashboard', () => screen.queryByRole('button', { name: 'Go to Dashboard' }))
    await user.keyboard('{Enter}')
    expect(await screen.findByRole('heading', { name: 'Dashboard page' })).toBeInTheDocument()
  })

  it('goes back with Shift+Tab and Enter, and the earlier step takes focus', async () => {
    const user = userEvent.setup()
    renderWizard()
    await tabTo(user, 'Use this vault', () => screen.queryByRole('button', { name: 'Use this vault' }))
    await user.keyboard('{Enter}')
    await waitFor(headingFocused('Connect a provider'))

    // From the heading, Shift+Tab walks back up through the header to its Back button.
    for (let i = 0; i < 4 && document.activeElement !== screen.getByRole('button', { name: 'Go back' }); i++) {
      await user.tab({ shift: true })
    }
    expect(screen.getByRole('button', { name: 'Go back' })).toHaveFocus()
    await user.keyboard('{Enter}')
    await waitFor(headingFocused('Choose a vault'))
    expect(screen.queryByRole('button', { name: 'Go back' })).not.toBeInTheDocument()
  })

  it('has no focus trap and leaves no control unreachable on any step, using only the keyboard', async () => {
    const user = userEvent.setup()
    renderWizard()

    const check = async () => {
      // A radio group is one stop: Tab reaches the checked radio and the arrow keys the rest.
      const expected = Array.from(document.querySelectorAll<HTMLElement>(TABBABLE)).filter(
        (el) => el.tabIndex >= 0 && !(el instanceof HTMLInputElement && el.type === 'radio' && !el.checked),
      )
      const { seen, left } = await tabCycle(user)
      expect(left, 'focus stayed inside the page past every control').toBe(true)
      expect(new Set(seen)).toEqual(new Set(expected))
      // Shift+Tab leaves the first control rather than stopping on it.
      await user.tab({ shift: true })
      expect(document.activeElement).not.toBe(seen[0])
    }

    await screen.findByRole('radio', { name: /OS keychain/ })
    await check()
    await tabTo(user, 'Use this vault', () => screen.queryByRole('button', { name: 'Use this vault' }))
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
