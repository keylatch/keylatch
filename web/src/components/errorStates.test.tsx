import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { FAILURES, failApi, serveApi, serveApiWithFailures, type Failure } from '@/test/server'
import { PMBrowseModal } from './PMBrowseModal'
import { ProviderCard } from './ProviderCard'
import { ProviderWizard } from './ProviderWizard'
import { ReadinessPillWidget } from './ReadinessPill'

const MESSAGE: Record<string, RegExp> = {
  '401': /session has expired, or you are not signed in/,
  '403': /not allowed to do that/,
  '404': /does not offer this/,
  '500': /gateway or daemon failed/,
  network: /Cannot reach keylatch/,
}

const server500: Failure = { name: '500', status: 500 }

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const wizard = () => render(<ProviderWizard onSuccess={async () => {}} onClose={() => {}} />)

describe('ProviderWizard', () => {
  it.each(FAILURES)('says what happened when the provider list fails with $name, and lists no provider', async (failure) => {
    failApi(failure)
    wizard()
    const alert = await screen.findAllByRole('alert')
    expect(alert.some((a) => MESSAGE[failure.name].test(a.textContent ?? ''))).toBe(true)
    expect(screen.queryByRole('button', { name: /Select OpenRouter/ })).not.toBeInTheDocument()
    expect(screen.queryByText('No providers')).not.toBeInTheDocument()
  })

  it('offers Retry for a failed provider list and loads the list once the server answers', async () => {
    failApi(server500)
    wizard()
    const retry = await screen.findByRole('button', { name: 'Retry' })
    serveApi()
    await userEvent.click(retry)
    expect(await screen.findByRole('button', { name: 'Select OpenRouter' })).toBeInTheDocument()
  })

  it('shows an error and no stand-in field when a provider\'s fields cannot be loaded', async () => {
    serveApiWithFailures({ '/v1/providers/openrouter': server500 })
    wizard()
    await userEvent.click(await screen.findByRole('button', { name: 'Select OpenRouter' }))
    const alert = await screen.findByText(/Could not load the credential fields/)
    expect(alert.closest('[role="alert"]')).toHaveTextContent(MESSAGE['500'])
    expect(screen.queryByLabelText(/API Key/)).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save Connection' })).toBeDisabled()
  })

  it('says so, and offers Retry, when it cannot tell which password managers exist', async () => {
    serveApiWithFailures({ '/api/password-managers': { name: 'network' } })
    wizard()
    await userEvent.click(await screen.findByRole('button', { name: 'Select OpenRouter' }))
    await screen.findByLabelText(/API Key/)
    const alert = await screen.findByText(/Could not check which password managers are available/)
    expect(alert.closest('[role="alert"]')).toHaveTextContent(MESSAGE.network)
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument()
  })

  it('says the list is empty, not failed, when the server has no providers', async () => {
    serveApi({ '/v1/providers': [] })
    wizard()
    expect(await screen.findByText('No providers')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})

describe('PMBrowseModal', () => {
  it.each(FAILURES)('says what happened when the listing fails with $name, and lists no item', async (failure) => {
    failApi(failure)
    render(<PMBrowseModal pm="op" onSelect={() => {}} onClose={() => {}} />)
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(MESSAGE[failure.name])
    expect(screen.queryByRole('list', { name: 'Password manager items' })).not.toBeInTheDocument()
    expect(screen.queryByText(/Not signed in/)).not.toBeInTheDocument()
    // The URI can still be typed in by hand.
    expect(screen.getByLabelText(/Complete the URI/)).toBeInTheDocument()
  })

  it('retries and then lists the items', async () => {
    failApi(server500)
    render(<PMBrowseModal pm="op" onSelect={() => {}} onClose={() => {}} />)
    await screen.findByRole('alert')
    serveApi({ '/api/pm-browse': { authenticated: true, items: [{ id: 'vault/item', title: 'My item' }] } })
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByRole('button', { name: 'My item' })).toBeInTheDocument()
  })
})

describe('ReadinessPillWidget', () => {
  it('says nothing about readiness until the daemon has answered', async () => {
    serveApi()
    render(<ReadinessPillWidget connections={[]} />)
    expect(screen.getByRole('status')).toHaveTextContent('Checking readiness')
    expect(screen.queryByText(/Not ready/)).not.toBeInTheDocument()
    await screen.findByText(/Not ready|Ready for agents/)
  })

  it.each(FAILURES)('says it could not read the status for $name, not that the daemon is down', async (failure) => {
    failApi(failure)
    render(<ReadinessPillWidget connections={[]} />)
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(/Could not read the daemon status/)
    expect(alert).toHaveTextContent(MESSAGE[failure.name])
    expect(screen.queryByText(/daemon not running/)).not.toBeInTheDocument()
    expect(screen.queryByText('Ready for agents')).not.toBeInTheDocument()
  })

  it('recovers on Retry', async () => {
    failApi(server500)
    render(<ReadinessPillWidget connections={[]} />)
    await screen.findByRole('alert')
    serveApi()
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText(/Not ready — no provider verified/)).toBeInTheDocument()
  })
})

describe('ProviderCard health', () => {
  const connection = {
    id: 'default/github/work',
    name: 'github',
    provider: 'github',
    account: 'work',
    namespace: 'default',
    status: 'ok',
    fields: [{ name: 'token', mode: 'direct' as const }],
  }

  it.each(FAILURES)('shows the health check as unavailable, not healthy, for $name', async (failure) => {
    failApi(failure)
    render(<ProviderCard connection={connection} />)
    expect(await screen.findByText('Health check unavailable')).toBeInTheDocument()
    expect(screen.queryByText('Healthy')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Show health details' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(MESSAGE[failure.name])
  })
})
