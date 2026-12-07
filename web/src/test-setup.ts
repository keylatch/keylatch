import '@testing-library/jest-dom/vitest'
import * as axeMatchers from 'vitest-axe/matchers'
import 'vitest-axe/extend-expect'

// Registers expect(...).toHaveNoViolations(). axe in jsdom has no layout engine, so it cannot
// check colour contrast, target size or scrollable regions; those are covered by the contrast
// test on the design tokens instead (src/styles/contrast.test.ts).
expect.extend(axeMatchers)

// Mock window.matchMedia for jsdom (not implemented in jsdom).
Object.defineProperty(window, 'matchMedia', {
  writable: true,
  value: vi.fn().mockImplementation((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    dispatchEvent: vi.fn(),
  })),
})

// jsdom has no canvas; axe probes one for icon ligatures and treats null as "not available".
HTMLCanvasElement.prototype.getContext = (() => null) as typeof HTMLCanvasElement.prototype.getContext
