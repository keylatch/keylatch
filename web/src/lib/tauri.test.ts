import { safeInvoke } from './tauri'

describe('safeInvoke outside the desktop app', () => {
  it.each(['install_cli', 'bootstrap', 'connect_provider', 'run_agent', 'anything_else'])(
    'rejects %s as desktop only',
    async (command) => {
      await expect(safeInvoke(command)).rejects.toThrow(/desktop app only/)
    },
  )
})
