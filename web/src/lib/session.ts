import { createContext, useContext } from 'react'
import { scopeAtLeast } from './scope'

/** What GET /api/status says about this browser session. */
export interface Session {
  scope: string
  demo: boolean
}

/**
 * The App provides the real value after reading /api/status once and never renders a page
 * without it. The default is only for components rendered on their own in tests.
 */
export const SessionContext = createContext<Session>({ scope: 'token-minting', demo: false })

export const useSession = () => useContext(SessionContext)

/** Gateway and token routes exist from admin scope up, and never on a demo server. */
export const canUseGateway = (s: Session) => !s.demo && scopeAtLeast(s.scope, 'admin')

/** Issuing a token needs a session opened with token-minting scope. */
export const canMintTokens = (s: Session) => canUseGateway(s) && scopeAtLeast(s.scope, 'token-minting')
