const SCOPE_RANK = ['status-only', 'setup', 'admin', 'token-minting']

/** True when the session scope reported by /api/status is at least `need`. Unknown scopes rank lowest. */
export function scopeAtLeast(have: string, need: string): boolean {
  return SCOPE_RANK.indexOf(have) >= SCOPE_RANK.indexOf(need)
}
