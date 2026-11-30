import { safeRelaunch } from './tauri'

describe('safeRelaunch', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('reports that a restart is required and does not reload the page', async () => {
    const reload = vi.fn()
    vi.stubGlobal('location', { ...window.location, reload })
    await expect(safeRelaunch()).resolves.toBe('restart-required')
    expect(reload).not.toHaveBeenCalled()
  })
})
