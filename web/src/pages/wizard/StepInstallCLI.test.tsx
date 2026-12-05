import { render, screen } from '@testing-library/react'
import { StepInstallCLI, INSTALL_COMMAND, INSTALL_DOC_URL, SCOOP_COMMAND } from './StepInstallCLI'

describe('StepInstallCLI', () => {
  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__
  })

  it.each([false, true])('points to the installation guide and offers no install button (desktop: %s)', (desktop) => {
    if (desktop) Object.assign(window, { __TAURI_INTERNALS__: {} })
    render(<StepInstallCLI />)
    expect(screen.getByRole('link', { name: 'installation guide' })).toHaveAttribute('href', INSTALL_DOC_URL)
    expect(screen.getByText(INSTALL_COMMAND)).toBeInTheDocument()
    expect(screen.getByText(SCOOP_COMMAND)).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })
})
