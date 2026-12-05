import { expect } from 'vitest'
import type userEvent from '@testing-library/user-event'

export type User = ReturnType<typeof userEvent.setup>

/** Every control a Tab press can land on. */
export const TABBABLE =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

/** Presses Tab until `target()` has focus. Fails if it cannot be reached within `limit` presses. */
export async function tabTo(user: User, label: string, target: () => HTMLElement | null, limit = 12) {
  for (let i = 0; i < limit; i++) {
    const el = target()
    if (el && el === document.activeElement) return
    await user.tab()
  }
  expect(target(), `${label} could not be reached with Tab`).toHaveFocus()
}

/**
 * Presses Tab through the whole page once and returns what took focus, in order. `left` is true
 * when focus then left the page (to the browser) or came back to the first control: either way
 * nothing held it.
 */
export async function tabCycle(user: User) {
  const seen: Element[] = []
  // Start from the top of the page, as a fresh Tab press from the browser's address bar would.
  if (document.activeElement instanceof HTMLElement) document.activeElement.blur()
  for (let i = 0; i < 40; i++) {
    await user.tab()
    const active = document.activeElement
    if (!active || active === document.body) return { seen, left: true }
    if (seen[0] === active) return { seen, left: true }
    seen.push(active)
  }
  return { seen, left: false }
}
