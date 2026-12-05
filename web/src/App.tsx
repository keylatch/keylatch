import { useEffect, useState } from 'react'
import { BrowserRouter, Routes, Route, Navigate, useNavigate, useLocation } from 'react-router-dom'
import { AppShell } from './components/AppShell'
import { Dashboard } from './pages/Dashboard'
import { FirstRun } from './pages/wizard/FirstRun'
import { ApprovalInbox } from './pages/ApprovalInbox'
import { AgentSetup } from './pages/AgentSetup'
import { Settings } from './pages/Settings'
import { Connections } from './pages/Connections'
import { Diagnostics } from './pages/Diagnostics'
import { Gateway } from './pages/Gateway'
import { Tokens } from './pages/Tokens'
import { api, DEV_MOCK } from './lib/api'
import { scopeAtLeast } from './lib/scope'
import { SessionContext, canUseGateway, useSession, type Session } from './lib/session'
import { Loading, ErrorState } from './components/state'

/**
 * FirstRunGuard — on mount checks whether this looks like a fresh install.
 *
 * Conditions for redirect to /first-run:
 * - Not in mock/dev mode (DEV_MOCK skips the check — mock always has stub connections)
 * - GET /api/connections returns an empty list
 * - The session is not a demo server
 *
 * Renders children immediately — the guard fires async so it never blocks render.
 */
function FirstRunGuard({ children }: { children: React.ReactNode }) {
  const navigate = useNavigate()
  const location = useLocation()
  const { demo } = useSession()

  useEffect(() => {
    // Skip in mock mode — stub data always includes connections.
    if (DEV_MOCK) return
    // Skip if already on the first-run route to avoid redirect loops.
    if (location.pathname.startsWith('/first-run')) return
    // Only redirect from the root path — sub-routes are accessed intentionally
    // (e.g. bookmarked /settings or /diagnostics on a fresh install should still work).
    if (location.pathname !== '/') return

    const controller = new AbortController()

    api
      .get<{ connections: unknown[] }>('/api/connections', { signal: controller.signal })
      .then((connData) => {
        const hasNoConnections = (connData.connections ?? []).length === 0
        if (hasNoConnections && !demo) {
          navigate('/first-run', { replace: true })
        }
      })
      .catch(() => {
        // Network error — don't redirect; let the user see whatever page they're on.
      })

    return () => { controller.abort() }
    // Runs once on mount: the check is for the first page load only, not for later navigation or session changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps -- intentional: run only on mount
  }, [])

  return <>{children}</>
}

/** What a status-only session sees: the server mounts no other page for it. */
function StatusOnlyHome() {
  return (
    <div className="space-y-2">
      <h1 className="text-xl font-semibold text-foreground">Status</h1>
      <p className="text-sm text-muted-foreground">
        This session can report status only. Open the UI from a terminal outside an agent session to manage connections.
      </p>
    </div>
  )
}

const UNREADABLE_SESSION = 'The server reported a session scope this version does not know.'

type SessionState =
  | { status: 'loading' }
  | { status: 'error'; error: unknown }
  | { status: 'ready'; session: Session }

/** Reads /api/status once. A failed read or an unknown scope is an error, never a wider session. */
function useSessionState(): [SessionState, () => void] {
  const [state, setState] = useState<SessionState>(
    DEV_MOCK ? { status: 'ready', session: { scope: 'token-minting', demo: false } } : { status: 'loading' },
  )
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    if (DEV_MOCK) return
    const controller = new AbortController()
    api
      .get<{ scope?: string; demo?: boolean }>('/api/status', { signal: controller.signal })
      .then((s) => {
        if (controller.signal.aborted) return
        if (typeof s.scope === 'string' && scopeAtLeast(s.scope, 'status-only')) {
          setState({ status: 'ready', session: { scope: s.scope, demo: s.demo === true } })
        } else {
          setState({ status: 'error', error: new Error(UNREADABLE_SESSION) })
        }
      })
      .catch((error: unknown) => { if (!controller.signal.aborted) setState({ status: 'error', error }) })
    return () => controller.abort()
  }, [attempt])
  const retry = () => {
    setState({ status: 'loading' })
    setAttempt((n) => n + 1)
  }
  return [state, retry]
}

function SessionLoading() {
  return (
    <main className="flex h-screen items-center justify-center">
      <Loading label="Loading Keylatch" />
    </main>
  )
}

function SessionError({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  return (
    <main className="mx-auto flex h-screen max-w-md flex-col items-center justify-center gap-4 px-6">
      <h1 className="text-xl font-semibold text-foreground">Keylatch</h1>
      <ErrorState error={error} what="Keylatch could not read this session, so it is not showing any pages" onRetry={onRetry} />
    </main>
  )
}

/**
 * App — root router.
 *
 * Route guard: if the server reports a fresh state (no connections),
 * users are redirected to /first-run. A status-only session gets one page.
 */
export default function App() {
  const [state, retry] = useSessionState()
  if (state.status === 'loading') return <SessionLoading />
  if (state.status === 'error') return <SessionError error={state.error} onRetry={retry} />
  const { session } = state
  const { scope } = session

  if (scope === 'status-only') {
    return (
      <BrowserRouter>
        <Routes>
          <Route
            path="*"
            element={
              <AppShell scope={scope}>
                <StatusOnlyHome />
              </AppShell>
            }
          />
        </Routes>
      </BrowserRouter>
    )
  }

  return (
    <SessionContext.Provider value={session}>
      <BrowserRouter>
        <FirstRunGuard>
          <Routes>
            <Route path="/first-run/*" element={<FirstRun />} />
            <Route
              path="/*"
              element={
                <AppShell scope={scope} demo={session.demo}>
                  <Routes>
                    <Route index element={<Dashboard />} />
                    <Route path="connections" element={<Connections />} />
                    <Route path="approvals" element={<ApprovalInbox />} />
                    {canUseGateway(session) && <Route path="gateway" element={<Gateway />} />}
                    {canUseGateway(session) && <Route path="tokens" element={<Tokens />} />}
                    <Route path="agent" element={<AgentSetup />} />
                    <Route path="settings" element={<Settings />} />
                    <Route path="diagnostics" element={<Diagnostics />} />
                    <Route path="*" element={<Navigate to="/" replace />} />
                  </Routes>
                </AppShell>
              }
            />
          </Routes>
        </FirstRunGuard>
      </BrowserRouter>
    </SessionContext.Provider>
  )
}
