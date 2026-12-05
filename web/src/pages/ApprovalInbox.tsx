import { useCallback, useEffect, useRef, useState } from 'react'
import { ApprovalCard } from '../components/ApprovalCard'
import type { Approval } from '../lib/types'
import { api, DEV_MOCK } from '../lib/api'
import { errorMessage } from '../lib/errors'
import { Loading, ErrorState, EmptyState } from '../components/state'
import { scopeAtLeast } from '../lib/scope'
import { useSession } from '../lib/session'

const DECISION_REASONS: Record<string, string> = {
  presence_required: 'Confirm with your operating system first: answer its password, fingerprint or approval prompt, then decide again.',
  not_found: 'This request is no longer open. It may have been decided or have expired.',
  unavailable: 'The approval broker is unavailable. Check that the keylatch broker is running, then try again.',
  forbidden: 'Deciding needs an admin session.',
}

/** The sentence for a failed decision: the broker's reason code in plain words, else the error's own text. */
function decisionMessage(err: unknown, action: 'approve' | 'deny'): string {
  const body = err && typeof err === 'object' && 'body' in err ? (err as { body: unknown }).body : undefined
  if (typeof body === 'string') {
    try {
      const code = (JSON.parse(body) as { error?: unknown }).error
      if (typeof code === 'string' && DECISION_REASONS[code]) return DECISION_REASONS[code]
    } catch {
      // Not JSON: fall back to the generic message.
    }
  }
  return errorMessage(err, `Failed to ${action} request`)
}

export function ApprovalInbox() {
  const canDecide = scopeAtLeast(useSession().scope, 'admin')
  const [approvals, setApprovals] = useState<Approval[]>([])
  const [loaded, setLoaded] = useState(false)
  const [connected, setConnected] = useState(false)
  const [listError, setListError] = useState<{ error: unknown } | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const mounted = useRef(false)
  const generation = useRef(0)
  const deciding = useRef(new Map<string, AbortController>())

  const fetchApprovals = useCallback(async () => {
    const current = ++generation.current
    try {
      const entries = await api.get<Approval[]>('/api/approvals')
      if (!mounted.current || current !== generation.current || deciding.current.size > 0) return
      setApprovals(entries.filter((entry) => entry.status === 'pending'))
      setLoaded(true)
      setListError(null)
    } catch (err) {
      if (!mounted.current || current !== generation.current) return
      // A failed read leaves no list behind: old requests would pass for the current ones.
      setApprovals([])
      setLoaded(false)
      setListError({ error: err })
    }
  }, [])

  useEffect(() => {
    mounted.current = true
    let events: EventSource | undefined
    let poll: ReturnType<typeof setInterval> | undefined
    const startPolling = () => {
      if (!poll) poll = setInterval(() => { void fetchApprovals() }, 5000)
    }
    if (!DEV_MOCK) {
      try {
        events = new EventSource('/api/approvals/stream')
        events.addEventListener('approval', () => { void fetchApprovals() })
        events.onopen = () => {
          setConnected(true)
          clearInterval(poll)
          poll = undefined
        }
        events.onerror = () => {
          setConnected(false)
          startPolling()
        }
      } catch {
        startPolling()
      }
    } else {
      startPolling()
    }
    void fetchApprovals()
    return () => {
      mounted.current = false
      generation.current++
      events?.close()
      clearInterval(poll)
      for (const controller of deciding.current.values()) controller.abort()
    }
  }, [fetchApprovals])

  const decide = async (approval: Approval, action: 'approve' | 'deny') => {
    if (deciding.current.has(approval.token)) return
    const controller = new AbortController()
    deciding.current.set(approval.token, controller)
    generation.current++
    setActionError(null)
    try {
      await api.post(`/api/approvals/${approval.token}/${action}`, { digest: approval.digest }, { signal: controller.signal })
      if (mounted.current) setApprovals((prev) => prev.filter((entry) => entry.token !== approval.token))
    } catch (err) {
      if (mounted.current) setActionError(decisionMessage(err, action))
      throw err
    } finally {
      deciding.current.delete(approval.token)
      generation.current++
      if (mounted.current && deciding.current.size === 0) void fetchApprovals()
    }
  }

  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold tracking-tight text-foreground">Pending Approvals</h1>
      {!connected && <p className="sr-only" aria-live="polite">Using polling mode (SSE unavailable)</p>}
      {listError && (
        <ErrorState error={listError.error} what="Cannot load approval requests" onRetry={() => void fetchApprovals()} />
      )}
      {actionError && <p className="text-sm text-destructive" role="alert">{actionError}</p>}
      {!loaded && !listError && <Loading label="Loading approvals" inline />}
      {loaded && !listError && approvals.length === 0 && (
        <EmptyState title="No pending approvals" description="Requests from agents appear here the moment they ask." />
      )}
      <div className="space-y-3">
        {approvals.map((approval) => (
          <ApprovalCard
            key={`${approval.token}:${approval.digest}`}
            approval={approval}
            readOnly={!canDecide}
            onApprove={(entry) => decide(entry, 'approve')}
            onDeny={(entry) => decide(entry, 'deny')}
          />
        ))}
      </div>
    </div>
  )
}
