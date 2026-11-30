import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { StepDone } from './FirstRun'
import { StepGateway } from './StepGateway'
import { SessionContext, type Session } from '@/lib/session'

vi.mock('../../lib/api', async (orig) => ({
  ...(await orig<typeof import('../../lib/api')>()),
  api: { get: vi.fn().mockResolvedValue({ running: false, address: '', url: '', active_tokens: 0 }), post: vi.fn() },
}))

const inSession = (session: Session, ui: React.ReactNode) =>
  render(
    <SessionContext.Provider value={session}>
      <MemoryRouter>{ui}</MemoryRouter>
    </SessionContext.Provider>,
  )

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

describe('StepGateway below admin scope', () => {
  it('skips itself', () => {
    const onSuccess = vi.fn()
    inSession({ scope: 'setup', demo: false }, <StepGateway onSuccess={onSuccess} />)
    expect(onSuccess).toHaveBeenCalled()
    expect(screen.queryByText('Start the gateway')).not.toBeInTheDocument()
  })

  it('is shown to an admin session', () => {
    const onSuccess = vi.fn()
    inSession({ scope: 'admin', demo: false }, <StepGateway onSuccess={onSuccess} />)
    expect(onSuccess).not.toHaveBeenCalled()
    expect(screen.getByText('Start the gateway')).toBeInTheDocument()
  })
})
