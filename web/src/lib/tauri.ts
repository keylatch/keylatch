/**
 * The desktop window shows the UI served by the local sidecar, a page that cannot reach the
 * desktop shell, so the app cannot restart itself. Callers tell the person to restart it.
 */
export async function safeRelaunch(): Promise<'restart-required'> {
  return 'restart-required'
}
