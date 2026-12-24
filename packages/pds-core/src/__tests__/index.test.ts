/**
 * Tests for the pds-core entry point's mode selection.
 *
 * index.ts runs `main()` on import, so each test resets the module registry
 * and imports it fresh. `entryway-mode.js` is mocked. The ePDS branch is
 * stopped at its first config read (`loadPdsConfig`) with a sentinel error,
 * which proves the ePDS path was entered without starting a PDS.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  runEntrywayMode: vi.fn(),
  loadPdsConfig: vi.fn(),
  info: vi.fn(),
  fatal: vi.fn(),
  epdsEntered: new Error('epds-mode-entered'),
}))

vi.mock('dotenv', () => ({ config: vi.fn() }))
vi.mock('@atproto/pds', () => ({
  PDS: { create: vi.fn() },
  envToCfg: vi.fn(),
  envToSecrets: vi.fn(),
  readEnv: vi.fn(),
}))
vi.mock('@atproto/oauth-provider/errors', () => ({
  HandleUnavailableError: class extends Error {},
}))
vi.mock('../entryway-mode.js', () => ({
  runEntrywayMode: mocks.runEntrywayMode,
}))
vi.mock('../stock-boot.js', () => ({
  loadPdsConfig: mocks.loadPdsConfig,
  installShutdownHandlers: vi.fn(),
}))
vi.mock('@certified-app/shared', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>()
  return {
    ...actual,
    createLogger: () => ({ info: mocks.info, fatal: mocks.fatal }),
  }
})

async function startEntryPoint(): Promise<void> {
  vi.resetModules()
  await import('../index.js')
}

describe('pds-core entry point', () => {
  let exit: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    mocks.runEntrywayMode.mockResolvedValue(undefined)
    mocks.loadPdsConfig.mockImplementation(() => {
      throw mocks.epdsEntered
    })
    exit = vi
      .spyOn(process, 'exit')
      .mockImplementation((() => undefined) as never)
  })

  afterEach(() => {
    vi.unstubAllEnvs()
    vi.clearAllMocks()
    exit.mockRestore()
  })

  it.each([
    ['unset', undefined],
    ['empty', ''],
    ['epds', 'epds'],
  ])(
    'starts the ePDS integration when EPDS_MODE is %s',
    async (_label, value) => {
      vi.stubEnv('EPDS_MODE', value)

      await startEntryPoint()

      await vi.waitFor(() => {
        expect(mocks.fatal).toHaveBeenCalled()
      })
      expect(mocks.loadPdsConfig).toHaveBeenCalledTimes(1)
      expect(mocks.runEntrywayMode).not.toHaveBeenCalled()
      const [{ err }] = mocks.fatal.mock.calls[0] as [{ err: Error }]
      expect(err).toBe(mocks.epdsEntered)
    },
  )

  it('runs only the stock entryway boot when EPDS_MODE=entryway', async () => {
    vi.stubEnv('EPDS_MODE', 'entryway')

    await startEntryPoint()

    await vi.waitFor(() => {
      expect(mocks.runEntrywayMode).toHaveBeenCalledTimes(1)
    })
    expect(mocks.loadPdsConfig).not.toHaveBeenCalled()
  })

  it('refuses to start ePDS mode while PDS_ENTRYWAY_URL is still set', async () => {
    vi.stubEnv('EPDS_MODE', 'epds')
    mocks.loadPdsConfig.mockReturnValue({
      cfg: { entryway: { url: 'https://entryway.example' } },
      secrets: {},
    })

    await startEntryPoint()

    await vi.waitFor(() => {
      expect(exit).toHaveBeenCalledWith(1)
    })
    const [{ err }] = mocks.fatal.mock.calls[0] as [{ err: Error }]
    expect(err.message).toMatch(
      /EPDS_MODE=epds.*PDS_ENTRYWAY_URL.*Unset PDS_ENTRYWAY_URL/,
    )
  })

  it('exits non-zero without starting either mode on an invalid EPDS_MODE', async () => {
    vi.stubEnv('EPDS_MODE', 'entrway')

    await startEntryPoint()

    await vi.waitFor(() => {
      expect(exit).toHaveBeenCalledWith(1)
    })
    expect(mocks.loadPdsConfig).not.toHaveBeenCalled()
    expect(mocks.runEntrywayMode).not.toHaveBeenCalled()
    const [{ err }] = mocks.fatal.mock.calls[0] as [{ err: Error }]
    expect(err.message).toMatch(/Invalid EPDS_MODE "entrway"/)
  })

  it('exits non-zero when the selected mode fails to start', async () => {
    vi.stubEnv('EPDS_MODE', 'entryway')
    mocks.runEntrywayMode.mockRejectedValue(new Error('boom'))

    await startEntryPoint()

    await vi.waitFor(() => {
      expect(exit).toHaveBeenCalledWith(1)
    })
  })

  it('copies PORT to PDS_PORT in either mode', async () => {
    vi.stubEnv('EPDS_MODE', 'entryway')
    vi.stubEnv('PDS_PORT', undefined)
    vi.stubEnv('PORT', '8080')

    await startEntryPoint()

    await vi.waitFor(() => {
      expect(mocks.runEntrywayMode).toHaveBeenCalled()
    })
    expect(process.env.PDS_PORT).toBe('8080')
  })
})
