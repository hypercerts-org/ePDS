/**
 * Tests for the pds-core entry point's mode selection.
 *
 * index.ts runs `main()` on import, so each test resets the module registry
 * and imports it fresh with the mode runners mocked.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  runEpdsMode: vi.fn(),
  runEntrywayMode: vi.fn(),
  info: vi.fn(),
  fatal: vi.fn(),
}))

vi.mock('dotenv', () => ({ config: vi.fn() }))
vi.mock('../epds-mode.js', () => ({ runEpdsMode: mocks.runEpdsMode }))
vi.mock('../entryway-mode.js', () => ({
  runEntrywayMode: mocks.runEntrywayMode,
}))
vi.mock('@certified-app/shared', () => ({
  createLogger: () => ({ info: mocks.info, fatal: mocks.fatal }),
}))

async function startEntryPoint(): Promise<void> {
  vi.resetModules()
  await import('../index.js')
}

describe('pds-core entry point', () => {
  let exit: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    mocks.runEpdsMode.mockResolvedValue(undefined)
    mocks.runEntrywayMode.mockResolvedValue(undefined)
    exit = vi
      .spyOn(process, 'exit')
      .mockImplementation((() => undefined) as never)
  })

  afterEach(() => {
    vi.unstubAllEnvs()
    vi.clearAllMocks()
    exit.mockRestore()
  })

  it('runs the ePDS integration when EPDS_MODE is unset', async () => {
    vi.stubEnv('EPDS_MODE', undefined)

    await startEntryPoint()

    await vi.waitFor(() => {
      expect(mocks.runEpdsMode).toHaveBeenCalledTimes(1)
    })
    expect(mocks.runEntrywayMode).not.toHaveBeenCalled()
  })

  it('runs the ePDS integration when EPDS_MODE is empty', async () => {
    vi.stubEnv('EPDS_MODE', '')

    await startEntryPoint()

    await vi.waitFor(() => {
      expect(mocks.runEpdsMode).toHaveBeenCalledTimes(1)
    })
    expect(mocks.runEntrywayMode).not.toHaveBeenCalled()
  })

  it('runs the ePDS integration when EPDS_MODE=epds', async () => {
    vi.stubEnv('EPDS_MODE', 'epds')

    await startEntryPoint()

    await vi.waitFor(() => {
      expect(mocks.runEpdsMode).toHaveBeenCalledTimes(1)
    })
    expect(mocks.runEntrywayMode).not.toHaveBeenCalled()
  })

  it('runs only the stock entryway boot when EPDS_MODE=entryway', async () => {
    vi.stubEnv('EPDS_MODE', 'entryway')

    await startEntryPoint()

    await vi.waitFor(() => {
      expect(mocks.runEntrywayMode).toHaveBeenCalledTimes(1)
    })
    expect(mocks.runEpdsMode).not.toHaveBeenCalled()
  })

  it('exits non-zero without starting either mode on an invalid EPDS_MODE', async () => {
    vi.stubEnv('EPDS_MODE', 'entrway')

    await startEntryPoint()

    await vi.waitFor(() => {
      expect(exit).toHaveBeenCalledWith(1)
    })
    expect(mocks.runEpdsMode).not.toHaveBeenCalled()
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
