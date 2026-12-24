/**
 * Tests for the boot steps shared by both pds-core modes: upstream config
 * loading (including the version fallback) and SIGTERM/SIGINT shutdown.
 *
 * `@atproto/pds` is mocked; no PDS is created.
 */
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { PDS } from '@atproto/pds'

const mocks = vi.hoisted(() => ({
  readEnv: vi.fn(),
  envToCfg: vi.fn(),
  envToSecrets: vi.fn(),
}))

vi.mock('@atproto/pds', () => ({
  readEnv: mocks.readEnv,
  envToCfg: mocks.envToCfg,
  envToSecrets: mocks.envToSecrets,
}))
vi.mock('@certified-app/shared', () => ({
  createLogger: () => ({ info: vi.fn() }),
}))

import { installShutdownHandlers, loadPdsConfig } from '../stock-boot.js'

const installedPdsVersion: string = (
  JSON.parse(
    readFileSync(
      createRequire(import.meta.url).resolve('@atproto/pds/package.json'),
      'utf8',
    ),
  ) as { version: string }
).version

describe('loadPdsConfig', () => {
  beforeEach(() => {
    mocks.envToCfg.mockReturnValue({ service: { port: 3000 } })
    mocks.envToSecrets.mockReturnValue({ jwtSecret: 'jwt' })
  })

  afterEach(() => {
    vi.clearAllMocks()
  })

  it('converts the upstream environment into config and secrets', () => {
    const env: { version?: string } = {}
    mocks.readEnv.mockReturnValue(env)

    const loaded = loadPdsConfig()

    expect(mocks.envToCfg).toHaveBeenCalledWith(env)
    expect(mocks.envToSecrets).toHaveBeenCalledWith(env)
    expect(loaded).toEqual({
      cfg: { service: { port: 3000 } },
      secrets: { jwtSecret: 'jwt' },
    })
  })

  it('defaults the PDS version to the installed @atproto/pds version', () => {
    const env: { version?: string } = {}
    mocks.readEnv.mockReturnValue(env)

    loadPdsConfig()

    expect(env.version).toBe(installedPdsVersion)
  })

  it('keeps an operator-set PDS_VERSION', () => {
    const env: { version?: string } = { version: 'custom' }
    mocks.readEnv.mockReturnValue(env)

    loadPdsConfig()

    expect(env.version).toBe('custom')
  })
})

describe('installShutdownHandlers', () => {
  const SIGNALS = ['SIGTERM', 'SIGINT'] as const
  type Listener = () => Promise<void>
  let exit: ReturnType<typeof vi.spyOn>
  let before: Record<
    (typeof SIGNALS)[number],
    Array<(...args: never[]) => void>
  >
  let installed: Partial<Record<(typeof SIGNALS)[number], Listener>>

  /** Install the handlers on the real `process` and capture only the ones
   *  this call added, so other listeners (vitest's own) are untouched. */
  function install(pds: { destroy: () => Promise<void> }) {
    installShutdownHandlers(pds as unknown as PDS)
    for (const signal of SIGNALS) {
      installed[signal] = process
        .listeners(signal)
        .find((l) => !before[signal].includes(l)) as Listener | undefined
    }
  }

  beforeEach(() => {
    exit = vi
      .spyOn(process, 'exit')
      .mockImplementation((() => undefined) as never)
    before = {
      SIGTERM: process.listeners('SIGTERM'),
      SIGINT: process.listeners('SIGINT'),
    }
    installed = {}
  })

  afterEach(() => {
    for (const signal of SIGNALS) {
      const listener = installed[signal]
      if (listener) process.removeListener(signal, listener)
    }
    exit.mockRestore()
  })

  it.each(SIGNALS)('destroys the PDS and exits 0 on %s', async (signal) => {
    const pds = { destroy: vi.fn(() => Promise.resolve()) }
    install(pds)
    const handler = installed[signal]
    expect(handler).toBeTypeOf('function')

    await handler!()

    expect(pds.destroy).toHaveBeenCalledTimes(1)
    expect(exit).toHaveBeenCalledWith(0)
  })

  it('destroys the PDS before exiting', async () => {
    const order: string[] = []
    const pds = {
      destroy: vi.fn(() => {
        order.push('destroy')
        return Promise.resolve()
      }),
    }
    exit.mockImplementation((() => {
      order.push('exit')
    }) as never)
    install(pds)

    await installed.SIGTERM!()

    expect(order).toEqual(['destroy', 'exit'])
  })
})
