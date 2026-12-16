/**
 * Operational routes served in both pds-core modes: `/tls-check` (Caddy
 * on-demand TLS) and `/health` (container and platform healthchecks).
 *
 * These are ingress plumbing, not auth integration, so they are shared by
 * the `epds` and `entryway` modes and keep the same responses in both. That
 * lets an operator flip `EPDS_MODE` without touching healthchecks or Caddy.
 */
import type { Request, Response } from 'express'
import type { PDS } from '@atproto/pds'
import { createLogger, getEpdsVersion } from '@certified-app/shared'
import { canResolveHandle } from './lib/identifier-guards.js'

const logger = createLogger('pds-core')

export type OperationalRoutesOptions = {
  /**
   * Auth-service hostname that `/tls-check` approves alongside the PDS
   * hostname. It is only an allow-list entry for certificate issuance; no
   * request is made to it.
   */
  authHostname: string
}

export function installOperationalRoutes(
  pds: PDS,
  { authHostname }: OperationalRoutesOptions,
): void {
  pds.app.get('/tls-check', async (req, res) => {
    await checkHandleRoute(pds, authHostname, req, res)
  })

  pds.app.get('/health', (_req, res) => {
    res.json({ status: 'ok', service: 'epds', version: getEpdsVersion() })
  })
}

/** Caddy on-demand TLS ask handler.
 *  Returns 200 if the domain is the PDS hostname, the auth subdomain, or a
 *  valid hosted handle, so Caddy knows it should provision a certificate for it. */
async function checkHandleRoute(
  pds: PDS,
  authHostname: string,
  req: Request,
  res: Response,
): Promise<void> {
  try {
    const { domain } = req.query
    if (!domain || typeof domain !== 'string') {
      res.status(400).json({
        error: 'InvalidRequest',
        message: 'bad or missing domain query param',
      })
      return
    }
    // Allow the PDS hostname and the auth subdomain through unconditionally
    if (domain === pds.ctx.cfg.service.hostname || domain === authHostname) {
      res.json({ success: true })
      return
    }
    const isHostedHandle = pds.ctx.cfg.identity.serviceHandleDomains.find(
      (avail: string) => domain.endsWith(avail),
    )
    if (!isHostedHandle) {
      res.status(400).json({
        error: 'InvalidRequest',
        message: 'handles are not provided on this domain',
      })
      return
    }
    if (!canResolveHandle(domain)) {
      res.status(404).json({
        error: 'NotFound',
        message: 'handle not found for this domain',
      })
      return
    }
    const account = await pds.ctx.accountManager.getAccount(domain)
    if (!account) {
      res.status(404).json({
        error: 'NotFound',
        message: 'handle not found for this domain',
      })
      return
    }
    res.json({ success: true })
  } catch (err) {
    logger.error({ err }, 'check handle failed')
    res
      .status(500)
      .json({ error: 'InternalServerError', message: 'Internal Server Error' })
  }
}
