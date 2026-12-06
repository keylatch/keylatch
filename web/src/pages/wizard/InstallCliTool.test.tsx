import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { InstallCliTool } from './InstallCliTool'

const invoke = vi.fn()
// A plain function stands in for a shell that refuses, so the test runner does not count the rejection as its own.
let refuse: (() => Promise<never>) | null = null
vi.mock('@tauri-apps/api/core', () => ({ invoke: (...args: unknown[]) => (refuse ? refuse() : invoke(...args)) }))

const result = (over: Record<string, unknown>) => ({ status: 'installed', message: 'Done.', path: null, version: null, next: null, ...over })

describe('InstallCliTool', () => {
  beforeEach(() => {
    invoke.mockReset()
    refuse = null
  })
  afterEach(() => {
    cleanup()
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__
  })

  it('offers nothing in a browser', () => {
    const { container } = render(<InstallCliTool />)
    expect(container).toBeEmptyDOMElement()
  })

  describe('in the desktop app', () => {
    beforeEach(() => Object.assign(window, { __TAURI_INTERNALS__: {} }))

    it('asks the shell to install and shows what it answers, with the next step', async () => {
      invoke.mockResolvedValue(result({ message: 'The keylatch command is installed at /home/a/.local/bin/keylatch.', next: 'Add /home/a/.local/bin to your PATH, then open a new terminal.' }))
      render(<InstallCliTool />)
      await userEvent.click(screen.getByRole('button', { name: 'Install command line tool' }))
      expect(invoke).toHaveBeenCalledWith('cli_install')
      const status = await screen.findByRole('status')
      expect(status).toHaveAttribute('data-status', 'installed')
      expect(status).toHaveTextContent('installed at /home/a/.local/bin/keylatch')
      expect(status).toHaveTextContent('Add /home/a/.local/bin to your PATH')
    })

    it.each(['refused', 'unavailable'])('shows a %s answer as an alert', async (status) => {
      invoke.mockResolvedValue(result({ status, message: 'keylatch 0.2.0 is already installed at /opt/homebrew/bin/keylatch.' }))
      render(<InstallCliTool />)
      await userEvent.click(screen.getByRole('button', { name: 'Install command line tool' }))
      expect(await screen.findByRole('alert')).toHaveAttribute('data-status', status)
      expect(screen.queryByRole('link')).not.toBeInTheDocument()
    })

    it('points to the installation guide when the shell cannot be reached', async () => {
      refuse = () => Promise.reject(new Error('not allowed'))
      render(<InstallCliTool />)
      await userEvent.click(screen.getByRole('button', { name: 'Install command line tool' }))
      expect(await screen.findByRole('alert')).toHaveAttribute('data-status', 'failed')
      expect(screen.getByRole('link', { name: 'installation guide' })).toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'Install command line tool' })).toBeEnabled()
    })

    it('disables the button while the install runs', async () => {
      let finish: (value: unknown) => void = () => {}
      invoke.mockReturnValue(new Promise((resolve) => (finish = resolve)))
      render(<InstallCliTool />)
      await userEvent.click(screen.getByRole('button', { name: 'Install command line tool' }))
      expect(screen.getByRole('button', { name: 'Install command line tool' })).toBeDisabled()
      finish(result({}))
      expect(await screen.findByRole('status')).toBeInTheDocument()
    })
  })
})
