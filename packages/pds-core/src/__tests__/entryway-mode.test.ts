/**
 * Tests for runEntrywayMode() — the stock-PDS boot path behind an Entryway.
 *
 * `@atproto/pds` and the shared boot helpers are mocked, so no PDS starts.
 * What is verified is what ePDS itself does in this mode: validate the
 * Entryway settings, create the stock PDS from unmodified upstream config,
 * and register nothing beyond the operational routes. The ePDS auth modules
 * are mocked to throw on load, so the test fails if this path ever imports
 * them.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  create: vi.fn(),
  loadPdsConfig: vi.fn(),
  installShutdownHandlers: vi.fn(),
  forbidden: (name: string) => () => {
    throw new Error(`${name} must not be loaded in entryway mode`)
  },
}))

vi.mock('@atproto/pds', () => ({ PDS: { create: mocks.create } }))
vi.mock('../stock-boot.js', () => ({
  loadPdsConfig: mocks.loadPdsConfig,
  installShutdownHandlers: mocks.installShutdownHandlers,
}))
vi.mock('../epds-mode.js', mocks.forbidden('epds-mode'))
vi.mock('../auth-ui-guard.js', mocks.forbidden('auth-ui-guard'))
vi.mock('../cookie-domain.js', mocks.forbidden('cookie-domain'))
vi.mock('../preview-routes.js', mocks.forbidden('preview-routes'))
vi.mock('../lib/test-hooks.js', mocks.forbidden('test-hooks'))

import { runEntrywayMode } from '../entryway-mode.js'

const ENTRYWAY_ENV = {
  PDS_ENTRYWAY_URL: 'https://entryway.example',
  PDS_ENTRYWAY_DID: 'did:web:entryway.example',
  PDS_ENTRYWAY_JWT_VERIFY_KEY_K256_PUBLIC_KEY_HEX: '02abcdef',
  PDS_ENTRYWAY_PLC_ROTATION_KEY: 'did:key:zQ3shexample',
}

const EPDS_ONLY_ENV = [
  'AUTH_HOSTNAME',
  'EPDS_CALLBACK_SECRET',
  'EPDS_INTERNAL_SECRET',
  'EPDS_INVITE_CODE',
  'EPDS_TEST_HOOKS',
  'PDS_OAUTH_TRUSTED_CLIENTS',
  'PDS_SIGNUP_ALLOW_CONSENT_SKIP',
  'PDS_PREVIEW_ROUTES',
]

/** An express-app stand-in that records every route or middleware call. */
function makeRecordingApp() {
  const calls: string[] = []
  const app = new Proxy(
    {},
    {
      get:
        (_target, method: string) =>
        (...args: unknown[]) => {
          const path = typeof args[0] === 'string' ? ` ${args[0]}` : ''
          calls.push(`${method}${path}`)
        },
    },
  )
  return { app, calls }
}

function setupPds(cfgOverrides: Record<string, unknown> = {}) {
  const { app, calls } = makeRecordingApp()
  const pds = { app, start: vi.fn(() => Promise.resolve()) }
  const cfg = {
    service: { port: 3000 },
    entryway: {
      url: 'https://entryway.example',
      did: 'did:web:entryway.example',
    },
    ...cfgOverrides,
  }
  const secrets = { jwtSecret: 'jwt' }
  mocks.loadPdsConfig.mockReturnValue({ cfg, secrets })
  mocks.create.mockResolvedValue(pds)
  return { pds, cfg, secrets, calls }
}

describe('runEntrywayMode', () => {
  beforeEach(() => {
    for (const [name, value] of Object.entries(ENTRYWAY_ENV)) {
      vi.stubEnv(name, value)
    }
    for (const name of EPDS_ONLY_ENV) vi.stubEnv(name, undefined)
  })

  afterEach(() => {
    vi.unstubAllEnvs()
    vi.clearAllMocks()
  })

  it('creates the stock PDS from the unmodified upstream config and starts it', async () => {
    const { pds, cfg, secrets } = setupPds()

    await runEntrywayMode()

    expect(mocks.create).toHaveBeenCalledTimes(1)
    expect(mocks.create).toHaveBeenCalledWith(cfg, secrets)
    expect(pds.start).toHaveBeenCalledTimes(1)
    expect(mocks.installShutdownHandlers).toHaveBeenCalledWith(pds)
  })

  it('registers only the operational routes and no middleware', async () => {
    const { calls } = setupPds()

    await runEntrywayMode()

    // No app.use (middleware) and no OAuth, /_internal or /preview routes:
    // stock OAuth discovery and sign-in are left exactly as upstream serves them.
    expect([...calls].sort()).toEqual(['get /health', 'get /tls-check'])
  })

  it('starts without any ePDS-only variables set', async () => {
    setupPds()

    // No EPDS_CALLBACK_SECRET, EPDS_INTERNAL_SECRET or AUTH_HOSTNAME.
    await expect(runEntrywayMode()).resolves.toBeUndefined()
  })

  it('starts when leftover ePDS variables are still set', async () => {
    setupPds()
    vi.stubEnv('AUTH_HOSTNAME', 'auth.pds.example')
    vi.stubEnv('EPDS_CALLBACK_SECRET', 'secret')
    vi.stubEnv('EPDS_INTERNAL_SECRET', 'internal')
    vi.stubEnv('PDS_OAUTH_TRUSTED_CLIENTS', 'https://app.example/meta.json')
    vi.stubEnv('PDS_PREVIEW_ROUTES', '1')
    vi.stubEnv('EPDS_TEST_HOOKS', '1')

    await expect(runEntrywayMode()).resolves.toBeUndefined()
    expect(mocks.create).toHaveBeenCalledTimes(1)
  })

  it.each(Object.keys(ENTRYWAY_ENV))(
    'refuses to start when %s is missing',
    async (name) => {
      setupPds()
      vi.stubEnv(name, undefined)

      await expect(runEntrywayMode()).rejects.toThrow(
        new RegExp(`EPDS_MODE=entryway.*missing or empty: ${name}`),
      )
      // Fails before reading config or creating a PDS, so it cannot start
      // as a standalone PDS.
      expect(mocks.loadPdsConfig).not.toHaveBeenCalled()
      expect(mocks.create).not.toHaveBeenCalled()
    },
  )

  it('refuses to start when upstream does not enter entryway mode', async () => {
    setupPds({ entryway: null })

    await expect(runEntrywayMode()).rejects.toThrow(
      /did not enter entryway mode/,
    )
    expect(mocks.create).not.toHaveBeenCalled()
  })
})
