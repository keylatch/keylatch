import { describe, it, expect } from 'vitest'
import copy from './onboardingCopy.json'
import type { OnboardingCopy } from './types'

const typed: OnboardingCopy = copy as OnboardingCopy

describe('onboardingCopy.json', () => {
  it('lists the six steps in order', () => {
    expect(typed.steps).toEqual(['vault', 'connect', 'broker', 'agents', 'check', 'try'])
  })

  it('offers the vaults in order: OS keychain, 1Password, Bitwarden', () => {
    for (const path of ['cli', 'desktop'] as const) {
      expect(typed.paths[path].vault.choices?.map((c) => c.id)).toEqual([
        'keychain',
        '1password',
        'bitwarden',
      ])
    }
  })

  it('has copy for every step on every path', () => {
    for (const path of ['cli', 'docker', 'desktop'] as const) {
      for (const step of typed.steps) {
        expect(typed.paths[path][step].title).not.toBe('')
      }
    }
  })

  it('does not apply the broker step in Docker', () => {
    expect(typed.paths.docker.broker.not_applicable).toContain('the container is the boundary')
  })

  it('lists the Docker command prefixes', () => {
    expect(typed.docker_command_prefixes.length).toBeGreaterThan(0)
    for (const prefix of typed.docker_command_prefixes) {
      expect(prefix.startsWith('docker compose ')).toBe(true)
    }
  })

  it('gives every error a next command', () => {
    for (const e of typed.errors) {
      const ok =
        e.next.startsWith('keylatch ') ||
        typed.docker_command_prefixes.some((prefix) => e.next.startsWith(prefix))
      expect(ok, `${e.code}: ${e.next}`).toBe(true)
    }
  })
})
