/**
 * Privacy-friendly Plausible Analytics helpers for auth-service.
 *
 * All tracking is opt-in via `PLAUSIBLE_SCRIPT_URL` (the site-specific
 * Plausible v3 script URL, e.g. `https://analytics.hypercerts.org/js/pa-XXXX.js`).
 * When unset or invalid, head tags render empty, proxy routes are not mounted,
 * and server-side events are silent no-ops.
 *
 * Privacy guarantees:
 *   - Never forwards cookies, authorization headers, or query strings (which
 *     carry `request_uri`, `token`, `login_hint`, etc.).
 *   - Never includes PII (emails, DIDs, handles, tokens) in event props.
 *   - Fire-and-forget with a short timeout so analytics can never block or
 *     break authentication flows.
 */
import { createLogger } from '@certified-app/shared'
import { APIError } from 'better-auth/api'

const logger = createLogger('auth:analytics')

export const ANALYTICS_SCRIPT_PATH = '/m/s.js'
export const ANALYTICS_EVENT_PATH = '/m/e'

/**
 * Plausible v3 bootstrap: registers `window.plausible` and points event
 * delivery at our first-party proxy so requests never leave this origin.
 */
export const ANALYTICS_INIT_SCRIPT =
  `window.plausible=window.plausible||function(){(plausible.q=plausible.q||[]).push(arguments)},` +
  `plausible.init=plausible.init||function(i){plausible.o=i||{}};` +
  `plausible.init({endpoint:"${ANALYTICS_EVENT_PATH}"});`

export interface PlausibleConfig {
  scriptUrl: URL
  eventUrl: URL
}

export type AnalyticsEvent =
  | 'Auth started'
  | 'Session reused'
  | 'OTP sent'
  | 'OTP verified'
  | 'OTP failed'
  | 'Social sign-in started'
  | 'Social sign-in failed'
  | 'Sign in completed'
  | 'Sign up started'
  | 'Handle chosen'
  | 'Sign in timed out'
  | 'Recovery started'
  | 'Recovery verified'
  | 'Account login'
  | 'Backup email added'
  | 'Backup email verified'
  | 'Backup email removed'
  | 'Handle updated'
  | 'Session revoked'
  | 'All sessions revoked'
  | 'Sign out'
  | 'Account deleted'

export type AnalyticsProps = Record<string, string | number | boolean>

/**
 * Minimal request shape accepted by {@link trackServerEvent} so callers can
 * pass an Express Request, a Fetch Request, or a lightweight headers object.
 */
export interface AnalyticsRequestLike {
  ip?: string
  headers?:
    | Record<string, string | string[] | undefined>
    | { get: (name: string) => string | null }
  socket?: { remoteAddress?: string }
}

export interface TrackServerEventOptions {
  /** Site domain configured in Plausible (defaults to `AUTH_HOSTNAME`). */
  domain?: string
  /** Path reported to Plausible (query string is always stripped; defaults to `/`). */
  path?: string
  /** Safe categorical properties only (never PII). */
  props?: AnalyticsProps
  /** Incoming request used solely for `user-agent` and client IP forwarding. */
  req?: AnalyticsRequestLike
  /** Override `PLAUSIBLE_SCRIPT_URL` (primarily for tests). */
  scriptUrl?: string
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost'])
const EVENT_TIMEOUT_MS = 5_000

/**
 * Parses `PLAUSIBLE_SCRIPT_URL` and derives the matching `/api/event` endpoint
 * on the same origin. Returns `null` when unset or invalid.
 */
export function parsePlausibleConfig(
  raw: string | undefined = process.env.PLAUSIBLE_SCRIPT_URL,
): PlausibleConfig | null {
  const trimmed = raw?.trim()
  if (!trimmed) return null
  try {
    const scriptUrl = new URL(trimmed)
    const allowedProtocol =
      scriptUrl.protocol === 'https:' ||
      (scriptUrl.protocol === 'http:' && LOOPBACK_HOSTS.has(scriptUrl.hostname))
    if (!allowedProtocol || !scriptUrl.pathname.endsWith('.js')) return null
    return {
      scriptUrl,
      eventUrl: new URL('/api/event', scriptUrl.origin),
    }
  } catch {
    return null
  }
}

/**
 * Renders the first-party Plausible `<script>` tags for HTML `<head>`, or an
 * empty string when `PLAUSIBLE_SCRIPT_URL` is unset or invalid.
 */
export function renderAnalyticsHeadTags(
  rawScriptUrl: string | undefined = process.env.PLAUSIBLE_SCRIPT_URL,
): string {
  if (!parsePlausibleConfig(rawScriptUrl)) return ''
  return (
    `\n  <script async src="${ANALYTICS_SCRIPT_PATH}"></script>` +
    `\n  <script>${ANALYTICS_INIT_SCRIPT}</script>`
  )
}

/**
 * Extracts only the hostname of an OAuth `client_id` URL for categorical
 * analytics attribution (e.g. `certified.app`), never full paths or queries.
 */
export function safeClientHost(clientId?: string | null): string | undefined {
  if (!clientId) return undefined
  try {
    const hostname = new URL(clientId).hostname
    return hostname || undefined
  } catch {
    return undefined
  }
}

function readHeader(
  headers: AnalyticsRequestLike['headers'],
  name: string,
): string | undefined {
  if (!headers) return undefined
  if (typeof headers.get === 'function') {
    const val = headers.get(name)
    return typeof val === 'string' && val.trim() ? val.trim() : undefined
  }
  const raw = (headers as Record<string, string | string[] | undefined>)[name]
  if (typeof raw === 'string' && raw.trim()) return raw.trim()
  if (Array.isArray(raw) && typeof raw[0] === 'string' && raw[0].trim()) {
    return raw[0].trim()
  }
  return undefined
}

/**
 * Extracts the client IP from an Express/Node/Fetch request for Plausible's
 * daily-salt visitor counting (Plausible hashes and never stores raw IPs).
 */
export function extractClientIp(
  req?: AnalyticsRequestLike,
): string | undefined {
  if (!req) return undefined
  const forwarded = readHeader(req.headers, 'x-forwarded-for')
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim()
    if (first) return first
  }
  if (typeof req.ip === 'string' && req.ip.trim()) return req.ip.trim()
  const remote = req.socket?.remoteAddress?.trim()
  return remote || undefined
}

function sanitizePath(rawPath: string | undefined): string {
  if (!rawPath) return '/'
  const withoutQuery = rawPath.split('?')[0]?.split('#')[0] ?? '/'
  if (!withoutQuery) return '/'
  return withoutQuery.startsWith('/') ? withoutQuery : `/${withoutQuery}`
}

/**
 * Maps a better-auth 4xx OTP verification `APIError` to a low-cardinality
 * reason string for Plausible custom event properties.
 */
export function mapOtpFailureReason(
  error: unknown,
): 'expired' | 'invalid' | 'too_many_attempts' | 'other' {
  if (!(error instanceof APIError)) return 'other'
  const reason = error.body?.message ?? error.message
  if (reason === 'OTP expired') return 'expired'
  if (reason === 'Invalid OTP') return 'invalid'
  if (reason === 'Too many attempts') return 'too_many_attempts'
  return 'other'
}

/**
 * Records a custom Plausible event server-side without blocking the caller.
 * No-ops when `PLAUSIBLE_SCRIPT_URL` is unset or invalid.
 */
export function trackServerEvent(
  name: AnalyticsEvent,
  options: TrackServerEventOptions = {},
): void {
  const config = parsePlausibleConfig(options.scriptUrl)
  if (!config) return

  const domain = (
    options.domain ||
    process.env.AUTH_HOSTNAME ||
    'auth.localhost'
  ).trim()
  const pathname = sanitizePath(options.path)
  const url = `https://${domain}${pathname}`

  const headers: Record<string, string> = {
    'content-type': 'application/json',
  }
  const userAgent = readHeader(options.req?.headers, 'user-agent')
  if (userAgent) headers['user-agent'] = userAgent
  const ip = extractClientIp(options.req)
  if (ip) headers['x-forwarded-for'] = ip

  const payload: {
    name: AnalyticsEvent
    url: string
    domain: string
    props?: AnalyticsProps
  } = {
    name,
    url,
    domain,
  }
  if (options.props && Object.keys(options.props).length > 0) {
    payload.props = options.props
  }

  void fetch(config.eventUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
    redirect: 'error',
    signal: AbortSignal.timeout(EVENT_TIMEOUT_MS),
  })
    .then((res) => {
      if (!res.ok) {
        logger.debug(
          { status: res.status, event: name },
          'Plausible server event rejected',
        )
      }
    })
    .catch((err: unknown) => {
      logger.debug({ err, event: name }, 'Plausible server event failed')
    })
}
