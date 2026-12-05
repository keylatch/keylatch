import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { EmptyState, ErrorState, Loading } from '.'

const apiErr = (status: number, body = '') => Object.assign(new Error(`API ${status}`), { status, body })

describe('Loading', () => {
  it('announces what is loading', () => {
    render(<Loading label="Loading connections" />)
    expect(screen.getByRole('status')).toHaveTextContent('Loading connections')
  })
})

describe('ErrorState', () => {
  it('is an alert that says what failed and why', () => {
    render(<ErrorState error={apiErr(500)} what="Could not load the tokens" onRetry={() => {}} />)
    const alert = screen.getByRole('alert')
    expect(alert).toHaveTextContent('Could not load the tokens')
    expect(alert).toHaveTextContent('gateway or daemon failed')
  })

  it('offers Retry for a failure that can pass and calls it', async () => {
    const onRetry = vi.fn()
    render(<ErrorState error={new TypeError('Failed to fetch')} onRetry={onRetry} />)
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(onRetry).toHaveBeenCalledOnce()
  })

  it.each([401, 403])('offers no Retry for a %s, where trying again cannot help', (status) => {
    render(<ErrorState error={apiErr(status)} onRetry={() => {}} />)
    expect(screen.queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument()
  })

  it('offers no Retry when no retry action is given', () => {
    render(<ErrorState error={apiErr(500)} />)
    expect(screen.queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument()
  })

  it('shows the reason the server gave below the message', () => {
    render(<ErrorState error={apiErr(500, '{"error":"the backend is locked"}')} />)
    expect(screen.getByText('the backend is locked')).toBeInTheDocument()
  })
})

describe('EmptyState', () => {
  it('says what is missing and offers the action that fixes it', () => {
    render(<EmptyState title="No connections yet" description="Add one first." action={<button>Add</button>} />)
    expect(screen.getByText('No connections yet')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add' })).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})
