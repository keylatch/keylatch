import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const tauri = vi.hoisted(() => ({ invoke: vi.fn(), listen: vi.fn(), relaunch: vi.fn() }))
vi.mock('@tauri-apps/api/core', () => ({ invoke: tauri.invoke }))
vi.mock('@tauri-apps/api/event', () => ({ listen: tauri.listen }))
vi.mock('@tauri-apps/plugin-process', () => ({ relaunch: tauri.relaunch }))

import { isBundledStartPage, readSidecarStatus, restartApp, watchSidecarStatus } from './desktopShell'

beforeEach(() => vi.resetAllMocks())
afterEach(() => vi.resetAllMocks())

describe('isBundledStartPage', () => {
  it.each([
    [{ protocol: 'tauri:', hostname: 'localhost' }, true],
    [{ protocol: 'http:', hostname: 'tauri.localhost' }, true],
    [{ protocol: 'https:', hostname: 'tauri.localhost' }, true],
    [{ protocol: 'http:', hostname: '127.0.0.1' }, false],
    [{ protocol: 'http:', hostname: 'localhost' }, false],
    [{ protocol: 'http:', hostname: 'tauri.localhost.evil.test' }, false],
  ])('%o is %s', (location, expected) => {
    expect(isBundledStartPage(location)).toBe(expected)
  })
})

describe('the shell channel', () => {
  it('reads the status with the sidecar_status command', async () => {
    tauri.invoke.mockResolvedValue({ state: 'running' })
    await expect(readSidecarStatus()).resolves.toEqual({ state: 'running' })
    expect(tauri.invoke).toHaveBeenCalledWith('sidecar_status')
  })

  it('listens to the sidecar-status event and passes on its payload', async () => {
    const stop = vi.fn()
    tauri.listen.mockImplementation(async (_name: string, handler: (event: { payload: unknown }) => void) => {
      handler({ payload: { state: 'failed', reason: 'x' } })
      return stop
    })
    const seen: unknown[] = []
    const unlisten = await watchSidecarStatus((status) => seen.push(status))
    expect(tauri.listen).toHaveBeenCalledWith('sidecar-status', expect.any(Function))
    expect(seen).toEqual([{ state: 'failed', reason: 'x' }])
    expect(unlisten).toBe(stop)
  })

  it('restarts the app with the process plugin', async () => {
    tauri.relaunch.mockResolvedValue(undefined)
    await restartApp()
    expect(tauri.relaunch).toHaveBeenCalledOnce()
  })
})
