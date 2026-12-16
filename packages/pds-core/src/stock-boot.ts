/**
 * Boot steps shared by both pds-core modes (`epds` and `entryway`).
 *
 * Nothing here knows about ePDS auth. It only reads upstream's own
 * configuration, creates the stock PDS, and handles process shutdown, so
 * the entryway path can stay small and cannot pick up ePDS behaviour by
 * accident.
 */
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import {
  envToCfg,
  envToSecrets,
  readEnv,
  type PDS,
  type ServerConfig,
  type ServerSecrets,
} from '@atproto/pds'
import { createLogger } from '@certified-app/shared'

const logger = createLogger('pds-core')

/* v8 ignore next 4 -- module-level init, only testable via e2e */
const atprotoPdsPkg: { version: string } = JSON.parse(
  readFileSync(
    createRequire(import.meta.url).resolve('@atproto/pds/package.json'),
    'utf8',
  ),
)

/**
 * Read upstream PDS configuration from the environment.
 *
 * `applyPdsPortFallback()` must have run first: `readEnv()` reads `PDS_PORT`
 * and ignores the `PORT` that Railway injects.
 */
export function loadPdsConfig(): {
  cfg: ServerConfig
  secrets: ServerSecrets
} {
  const env = readEnv()
  env.version ??= atprotoPdsPkg.version
  return { cfg: envToCfg(env), secrets: envToSecrets(env) }
}

/** Destroy the PDS and exit cleanly on SIGTERM / SIGINT. */
export function installShutdownHandlers(pds: PDS): void {
  const shutdown = async () => {
    logger.info('ePDS shutting down')
    await pds.destroy()
    process.exit(0)
  }

  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}
