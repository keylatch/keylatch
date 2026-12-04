/**
 * The desktop app's own start page. The window opens on it before the keylatch daemon (the
 * sidecar) is up, and comes back to it if the daemon fails; once the daemon is ready the shell
 * replaces it with the UI the daemon serves. Only this page, at the app's bundled origin, can
 * reach the shell: the UI served by the daemon cannot.
 */
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { relaunch } from '@tauri-apps/plugin-process'

export type SidecarState = 'starting' | 'running' | 'restarting' | 'failed' | 'stopped'

/** What the shell reports about the daemon. `reason` is a sentence the shell wrote, never a raw error. */
export interface SidecarStatus {
  state: SidecarState
  attempt?: number
  reason?: string
}

const STATUS_EVENT = 'sidecar-status'
const STATUS_COMMAND = 'sidecar_status'

/** True on the page the desktop app bundles: its origin is the app's, not the daemon's loopback address. */
export function isBundledStartPage(location: Pick<Location, 'protocol' | 'hostname'> = window.location): boolean {
  return location.protocol === 'tauri:' || location.hostname === 'tauri.localhost'
}

/** The daemon's current status. */
export function readSidecarStatus(): Promise<SidecarStatus> {
  return invoke<SidecarStatus>(STATUS_COMMAND)
}

/** Calls `onChange` for every status change the shell publishes. Returns a function that stops listening. */
export async function watchSidecarStatus(onChange: (status: SidecarStatus) => void): Promise<() => void> {
  return listen<SidecarStatus>(STATUS_EVENT, (event) => onChange(event.payload))
}

/** Starts the app again, which starts the daemon again. */
export function restartApp(): Promise<void> {
  return relaunch()
}
