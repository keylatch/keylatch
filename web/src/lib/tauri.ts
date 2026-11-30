import { invoke } from '@tauri-apps/api/core'
import { relaunch } from '@tauri-apps/plugin-process'

const inTauri = () => typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window

/** Calls a desktop command. Outside the desktop app there is nothing to call, so it throws. */
export async function safeInvoke<T>(command: string, payload?: Record<string, unknown>): Promise<T> {
  if (!inTauri()) {
    throw new Error(`"${command}" is available in the desktop app only`)
  }
  return invoke<T>(command, payload)
}

/** Restarts the desktop app. In a browser, reloads the page instead. */
export async function safeRelaunch(): Promise<void> {
  if (!inTauri()) {
    setTimeout(() => window.location.reload(), 800)
    return
  }
  await relaunch()
}
