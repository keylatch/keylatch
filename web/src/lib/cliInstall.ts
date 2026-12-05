/**
 * Installing the command line tool is the desktop app's job: the shell links or registers the
 * `keylatch` command it bundles. This is the shell's answer, shown as it is.
 */
import { invoke } from '@tauri-apps/api/core'

export type CliInstallStatus = 'installed' | 'already_installed' | 'refused' | 'unavailable' | 'failed' | 'busy'

export interface CliInstallResult {
  status: CliInstallStatus
  /** One or two sentences for the person. */
  message: string
  path: string | null
  version: string | null
  /** What to do next, when the install alone is not enough. */
  next: string | null
}

const COMMAND = 'cli_install'

/** True in the desktop app's window, where the shell can install the command. */
export function canInstallCli(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

/** Asks the shell to install the bundled command line tool. */
export function installCli(): Promise<CliInstallResult> {
  return invoke<CliInstallResult>(COMMAND)
}
