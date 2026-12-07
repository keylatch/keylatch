import { render, screen, waitFor } from '@testing-library/react'
import { vi, describe, it, expect, beforeEach, afterEach } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import { Dashboard } from './Dashboard'

vi.mock('../lib/api', () => ({
  api: {
    get: vi.fn(),
  },
}))

// The readiness widget polls /api/status on its own; Dashboard behaviour is tested here.
vi.mock('../components/ReadinessPill', () => ({
  ReadinessPillWidget: () => null,
}))

import { api } from '../lib/api'

const mockApiGet = vi.mocked(api.get)

describe('Dashboard', () => {
  beforeEach(() => {
    mockApiGet.mockImplementation(async (path: string) => {
      if (path === '/api/approvals') return []
      return { connections: [] }
    })
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('shows the empty state when there are no connections', async () => {
    render(<MemoryRouter><Dashboard /></MemoryRouter>)
    await waitFor(() => {
      expect(screen.getByText(/No connections yet/)).toBeInTheDocument()
    })
  })

  it('requests only connections and approvals', async () => {
    render(<MemoryRouter><Dashboard /></MemoryRouter>)
    await waitFor(() => {
      expect(screen.getByLabelText('Connections')).toBeInTheDocument()
    })
    const paths = mockApiGet.mock.calls.map((c) => String(c[0]))
    expect(paths.sort()).toEqual(['/api/approvals', '/api/connections'])
  })

  it('shows a banner for pending approvals', async () => {
    mockApiGet.mockImplementation(async (path: string) => {
      if (path === '/api/approvals') return [
        { token: 'a1', status: 'pending' },
        { token: 'a2', status: 'pending' },
        { token: 'a3', status: 'approved' },
      ]
      return { connections: [] }
    })
    render(<MemoryRouter><Dashboard /></MemoryRouter>)
    await waitFor(() => {
      expect(screen.getByText(/2 pending approvals require attention/)).toBeInTheDocument()
    })
  })

  it('does not render an activity section', async () => {
    render(<MemoryRouter><Dashboard /></MemoryRouter>)
    await waitFor(() => {
      expect(screen.getByText(/No connections yet/)).toBeInTheDocument()
    })
    expect(screen.queryByLabelText('Recent activity')).not.toBeInTheDocument()
  })

  it('shows the error when loading fails', async () => {
    mockApiGet.mockRejectedValue(new Error('boom'))
    render(<MemoryRouter><Dashboard /></MemoryRouter>)
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('boom')
    })
  })
})
