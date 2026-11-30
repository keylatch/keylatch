import { render, screen } from '@testing-library/react'
import { StepInstallCLI, INSTALL_COMMAND } from './StepInstallCLI'

describe('StepInstallCLI', () => {
  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__
  })

  it.each([false, true])('shows the package-manager command and no button (desktop: %s)', (desktop) => {
    if (desktop) Object.assign(window, { __TAURI_INTERNALS__: {} })
    render(<StepInstallCLI />)
    expect(screen.getByText(INSTALL_COMMAND)).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })
})
