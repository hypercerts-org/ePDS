/**
 * pds-core entry point.
 *
 * One image, two runtime modes selected by `EPDS_MODE` (default `epds`):
 *   - `epds`:     the full ePDS integration (see ./epds-mode.ts)
 *   - `entryway`: stock @atproto/pds behind an Entryway (see ./entryway-mode.ts)
 *
 * This file only picks the mode. Each mode owns its own startup, so the
 * entryway path never executes the ePDS auth middleware setup.
 */
import * as dotenv from 'dotenv'
dotenv.config()

// @atproto/pds reads PDS_PORT, not PORT.  On Railway the platform injects
// PORT and uses it for healthchecks, so fall back to PORT when PDS_PORT is
// not explicitly set.  This must happen before readEnv(), in either mode.
import { applyPdsPortFallback } from './lib/resolve-port.js'
applyPdsPortFallback()

import { createLogger } from '@certified-app/shared'
import { resolveEpdsMode } from './lib/epds-mode.js'
import { runEpdsMode } from './epds-mode.js'
import { runEntrywayMode } from './entryway-mode.js'

const logger = createLogger('pds-core')

async function main() {
  const mode = resolveEpdsMode()
  logger.info({ mode }, 'Starting ePDS')

  switch (mode) {
    case 'entryway':
      return runEntrywayMode()
    case 'epds':
      return runEpdsMode()
  }
}

main().catch((err: unknown) => {
  logger.fatal({ err }, 'Failed to start ePDS')
  process.exit(1)
})
