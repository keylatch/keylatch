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
import { api, DEV_MOCK, scopeAtLeast } from './lib/api'

/**
 * FirstRunGuard — on mount checks whether this looks like a fresh install.
 *
 * Conditions for redirect to /first-run:
 * - Not in mock/dev mode (DEV_MOCK skips the check — mock always has stub connections)
 * - GET /api/connections returns an empty list
 * - GET /api/status returns { demo: false }
 *
 * Renders children immediately — the guard fires async so it never blocks render.
 */
function FirstRunGuard({ children }: { children: React.ReactNode }) {
  const navigate = useNavigate()
  const location = useLocation()

  useEffect(() => {
    // Skip in mock mode — stub data always includes connections.
    if (DEV_MOCK) return
    // Skip if already on the first-run route to avoid redirect loops.
    if (location.pathname.startsWith('/first-run')) return
    // Only redirect from the root path — sub-routes are accessed intentionally
    // (e.g. bookmarked /settings or /diagnostics on a fresh install should still work).
    if (location.pathname !== '/') return

    const controller = new AbortController()

    Promise.all([
      api.get<{ connections: unknown[] }>('/api/connections', { signal: controller.signal }),
      api.get<{ demo: boolean }>('/api/status', { signal: controller.signal }),
    ])
      .then(([connData, statusData]) => {
        const hasNoConnections = (connData.connections ?? []).length === 0
        const isNotDemo = !statusData.demo
        if (hasNoConnections && isNotDemo) {
          navigate('/first-run', { replace: true })
        }
      })
      .catch(() => {
        // Network error — don't redirect; let the user see whatever page they're on.
      })

    return () => { controller.abort() }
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

/** Reads the session scope from /api/status. A failed read keeps the full shell. */
function useScope(): string | null {
  const [scope, setScope] = useState<string | null>(DEV_MOCK ? 'admin' : null)
  useEffect(() => {
    if (DEV_MOCK) return
    const controller = new AbortController()
    api
      .get<{ scope?: string }>('/api/status', { signal: controller.signal })
      .then((s) => setScope(s.scope ?? 'admin'))
      .catch(() => { if (!controller.signal.aborted) setScope('admin') })
    return () => controller.abort()
  }, [])
  return scope
}

/**
 * App — root router.
 *
 * Route guard: if the server reports a fresh state (no connections),
 * users are redirected to /first-run. A status-only session gets one page.
 */
export default function App() {
  const scope = useScope()
  if (scope === null) return null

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
    <BrowserRouter>
      <FirstRunGuard>
        <Routes>
          <Route path="/first-run/*" element={<FirstRun />} />
          <Route
            path="/*"
            element={
              <AppShell scope={scope}>
                <Routes>
                  <Route index element={<Dashboard />} />
                  <Route path="connections" element={<Connections />} />
                  <Route path="approvals" element={<ApprovalInbox />} />
                  {scopeAtLeast(scope, 'admin') && <Route path="gateway" element={<Gateway />} />}
                  {scopeAtLeast(scope, 'admin') && <Route path="tokens" element={<Tokens />} />}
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
  )
}
