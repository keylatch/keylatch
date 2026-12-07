import { act, cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { expectNoViolations } from '@/test/axe'
import type { SidecarStatus } from '@/lib/desktopShell'
import { DesktopStatus } from './DesktopStatus'

const shell = vi.hoisted(() => ({
  read: vi.fn(),
  watch: vi.fn(),
  retry: vi.fn(),
}))

vi.mock('@/lib/desktopShell', () => ({
  readSidecarStatus: shell.read,
  watchSidecarStatus: shell.watch,
  retrySidecar: shell.retry,
}))

let publish: (status: SidecarStatus) => void
const unlisten = vi.fn()

beforeEach(() => {
  shell.read.mockResolvedValue({ state: 'starting' })
  shell.watch.mockImplementation(async (onChange: (status: SidecarStatus) => void) => {
    publish = onChange
    return unlisten
  })
  shell.retry.mockResolvedValue(undefined)
})
afterEach(() => {
  cleanup()
  vi.resetAllMocks()
})

describe('DesktopStatus', () => {
  it('shows a loading state while the daemon starts', async () => {
    render(<DesktopStatus />)
    expect(await screen.findByRole('status')).toHaveTextContent('Starting Keylatch')
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument()
  })

  it('shows the state the shell already has when the page opens late', async () => {
    shell.read.mockResolvedValue({ state: 'failed', reason: 'The keylatch daemon exited before it was ready.' })
    render(<DesktopStatus />)
    expect(await screen.findByRole('alert')).toHaveTextContent('The keylatch daemon exited before it was ready.')
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Keylatch could not start' })).toHaveFocus())
  })

  it('follows the shell from starting through restarting to opening', async () => {
    render(<DesktopStatus />)
    await screen.findByRole('status')

    act(() => publish({ state: 'restarting', attempt: 2, reason: 'The keylatch daemon did not report ready within 15 seconds.' }))
    expect(screen.getByRole('status')).toHaveTextContent('Restarting the keylatch daemon, attempt 2')
    expect(screen.getByText(/did not report ready within 15 seconds/)).toBeInTheDocument()

    act(() => publish({ state: 'running' }))
    expect(screen.getByRole('status')).toHaveTextContent('Opening Keylatch')
  })

  it('shows the failure with its reason and a Try again action, and asks the shell to retry', async () => {
    render(<DesktopStatus />)
    await screen.findByRole('status')

    act(() => publish({ state: 'failed', reason: 'The keylatch daemon did not report ready within 15 seconds.' }))

    expect(screen.getByRole('alert')).toHaveTextContent('did not report ready within 15 seconds')
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(shell.retry).toHaveBeenCalledOnce()
  })

  it('says so when the shell cannot start the daemon again', async () => {
    shell.retry.mockRejectedValue(new Error('denied'))
    render(<DesktopStatus />)
    await screen.findByRole('status')
    act(() => publish({ state: 'failed', reason: 'The keylatch daemon stopped unexpectedly.' }))

    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByText(/could not start the daemon again/)).toBeInTheDocument()
  })

  it('shows a failure, not a spinner, when the status cannot be read', async () => {
    shell.read.mockRejectedValue(new Error('no such command'))
    render(<DesktopStatus />)
    expect(await screen.findByRole('alert')).toHaveTextContent('could not read the state of its daemon')
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })

  it('shows a stopped daemon with no retry, because only a failed one can be retried', async () => {
    render(<DesktopStatus />)
    await screen.findByRole('status')
    act(() => publish({ state: 'stopped' }))
    expect(screen.getByRole('heading', { name: 'Keylatch has stopped' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument()
  })

  it('stops listening when it closes', async () => {
    const { unmount } = render(<DesktopStatus />)
    await waitFor(() => expect(shell.watch).toHaveBeenCalled())
    await screen.findByRole('status')
    unmount()
    expect(unlisten).toHaveBeenCalled()
  })

  it.each<SidecarStatus>([
    { state: 'starting' },
    { state: 'restarting', attempt: 1, reason: 'The keylatch daemon stopped unexpectedly.' },
    { state: 'failed', reason: 'The keylatch daemon stopped unexpectedly.' },
  ])('has no axe violations in the %o state', async (status) => {
    render(<DesktopStatus />)
    await screen.findByRole('status')
    act(() => publish(status))
    await expectNoViolations()
  })
})
