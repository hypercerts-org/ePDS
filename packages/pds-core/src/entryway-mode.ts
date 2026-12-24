/**
 * `EPDS_MODE=entryway`: run the stock upstream `@atproto/pds` behind an
 * Entryway, with no ePDS auth integration.
 *
 * Deliberately NOT installed here, so stock OAuth discovery and sign-in
 * behave exactly as upstream ships them:
 *   - the AS-metadata override and sec-fetch-site rewrite
 *   - `/oauth/epds-callback` and `/_internal/*`
 *   - the auth-UI guard, CSS/favicon injection, chooser enrichment,
 *     cookie-domain broadening, `/preview/*`, and the e2e test hooks
 *
 * Upstream decides what to serve from its own `PDS_ENTRYWAY_*` settings
 * (`cfg.entryway`); this module only makes sure they are present so the
 * process cannot silently start as a standalone PDS.
 *
 * Variables that belong to the `epds` mode (`AUTH_HOSTNAME`,
 * `EPDS_CALLBACK_SECRET`, `EPDS_INTERNAL_SECRET`, …) can stay set for a quick
 * rollback and are ignored. The one exception is `AUTH_HOSTNAME`, read only
 * for the `/tls-check` allow-list so Caddy's certificate policy does not
 * change when the mode is flipped.
 */
import { PDS } from '@atproto/pds'
import { createLogger } from '@certified-app/shared'
import { assertEntrywayEnv } from './lib/epds-mode.js'
import { installOperationalRoutes } from './operational-routes.js'
import { installShutdownHandlers, loadPdsConfig } from './stock-boot.js'

const logger = createLogger('pds-core')

export async function runEntrywayMode(): Promise<void> {
  assertEntrywayEnv()

  const { cfg, secrets } = loadPdsConfig()
  // Upstream enters entryway mode only when PDS_ENTRYWAY_URL is set; if its
  // config did not take effect, starting would be a silent standalone PDS.
  if (!cfg.entryway) {
    throw new Error(
      'EPDS_MODE=entryway is set but @atproto/pds did not enter entryway mode. ' +
        'Check the PDS_ENTRYWAY_* variables.',
    )
  }

  const pds = await PDS.create(cfg, secrets)

  installOperationalRoutes(pds, {
    authHostname: process.env.AUTH_HOSTNAME || 'auth.localhost',
  })

  await pds.start()
  logger.info(
    {
      port: cfg.service.port,
      entrywayUrl: cfg.entryway.url,
      entrywayDid: cfg.entryway.did,
    },
    'ePDS running in entryway mode (stock PDS, ePDS auth integration disabled)',
  )

  installShutdownHandlers(pds)
}
