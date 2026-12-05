import { configureAxe } from 'vitest-axe'
import { expect } from 'vitest'

/**
 * axe in jsdom has no layout engine, so the colour-contrast rule cannot run here and is switched
 * off rather than left to report nothing. Contrast is checked on the design tokens instead
 * (src/styles/contrast.test.ts).
 */
const axe = configureAxe({ rules: { 'color-contrast': { enabled: false } } })

/**
 * Asserts that `container` has no axe violations at all. The requirement is no serious or
 * critical ones; the pages meet the stricter bar, so the test holds them to it.
 */
export async function expectNoViolations(container: Element = document.body) {
  expect(await axe(container)).toHaveNoViolations()
}
