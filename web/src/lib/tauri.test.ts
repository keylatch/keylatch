import { safeRelaunch } from './tauri'

describe('safeRelaunch', () => {
  it('reports that a restart is required and does not reload the page', async () => {
    const reload = vi.fn()
    vi.stubGlobal('location', { ...window.location, reload })
    await expect(safeRelaunch()).resolves.toBe('restart-required')
    expect(reload).not.toHaveBeenCalled()
    vi.unstubAllGlobals()
  })
})
