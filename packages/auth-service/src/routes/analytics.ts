/**
 * First-party Plausible Analytics proxy routes (`/m/s.js` and `/m/e`).
 *
 * Mounted only when `PLAUSIBLE_SCRIPT_URL` is configured. Keeps tracking
 * script and event delivery on the auth service's own origin so existing CSP
 * rules stay strict and ad/tracker blockers don't drop pageviews.
 *
 * Strips all browser cookies and auth headers before forwarding upstream,
 * passing only `user-agent` and `x-forwarded-for`.
 */
import express, { type Router, type Request, type Response } from 'express'
import { createLogger } from '@certified-app/shared'
import { createAsyncRouter } from '../lib/async-router.js'
import {
  ANALYTICS_EVENT_PATH,
  ANALYTICS_SCRIPT_PATH,
  extractClientIp,
  type PlausibleConfig,
} from '../lib/analytics.js'

const logger = createLogger('auth:analytics-proxy')

const UPSTREAM_TIMEOUT_MS = 5_000
const SCRIPT_CACHE_CONTROL = 'public, max-age=3600'

export function createAnalyticsRouter(config: PlausibleConfig): Router {
  const router = createAsyncRouter()

  router.get(ANALYTICS_SCRIPT_PATH, async (_req: Request, res: Response) => {
    try {
      const upstream = await fetch(config.scriptUrl, {
        redirect: 'error',
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      })
      if (!upstream.ok) {
        logger.debug(
          { status: upstream.status },
          'Plausible script proxy upstream non-OK',
        )
        res.status(502).type('text/plain').send('Analytics unavailable')
        return
      }
      const script = await upstream.text()
      res
        .status(200)
        .setHeader('Cache-Control', SCRIPT_CACHE_CONTROL)
        .type('application/javascript; charset=utf-8')
        .send(script)
    } catch (err) {
      logger.debug({ err }, 'Plausible script proxy request failed')
      res.status(502).type('text/plain').send('Analytics unavailable')
    }
  })

  router.post(
    ANALYTICS_EVENT_PATH,
    express.text({ type: ['text/*', 'application/json'], limit: '16kb' }),
    async (req: Request, res: Response) => {
      const body =
        typeof req.body === 'string'
          ? req.body
          : req.body && typeof req.body === 'object'
            ? JSON.stringify(req.body)
            : ''
      if (!body) {
        res.status(400).end()
        return
      }

      const headers: Record<string, string> = {
        'content-type': 'application/json',
      }
      const userAgent = req.headers['user-agent']
      if (typeof userAgent === 'string' && userAgent.trim()) {
        headers['user-agent'] = userAgent.trim()
      }
      const ip = extractClientIp(req)
      if (ip) headers['x-forwarded-for'] = ip

      try {
        const upstream = await fetch(config.eventUrl, {
          method: 'POST',
          headers,
          body,
          redirect: 'error',
          signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
        })
        const text = await upstream.text()
        res.status(upstream.status).type('text/plain').send(text)
      } catch (err) {
        logger.debug({ err }, 'Plausible event proxy request failed')
        res.status(502).end()
      }
    },
  )

  return router
}
