import { render, screen } from '@testing-library/react'
import { StepInstallCLI, INSTALL_COMMAND } from './StepInstallCLI'

describe('StepInstallCLI in a browser', () => {
  it('shows the package-manager command and no install button', () => {
    render(<StepInstallCLI />)

    expect(screen.getByText(INSTALL_COMMAND)).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Install keylatch CLI/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })
})
