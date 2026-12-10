/**
 * Privacy-friendly, strictly server-side Plausible Analytics for auth-service.
 *
 * Opt-in via `PLAUSIBLE_SCRIPT_URL` (the site-specific Plausible v3 script URL,
 * e.g. `https://analytics.hypercerts.org/js/pa-XXXX.js`). Only its origin is
 * used to derive `/api/event`; no client-side script is injected into auth
 * HTML pages and no proxy routes are exposed.
 *
 * Guarantees for the authentication critical path:
 *   - Never blocks, awaits, or throws synchronously into auth routes or hooks.
 *   - Bounded concurrency (MAX_IN_FLIGHT_EVENTS) and short timeout (2s) so a
 *     Plausible outage or blackhole drops excess events immediately without
 *     accumulating memory or starving sockets.
 *   - Own connection pool with event-loop DNS (dns.Resolver), so a hanging
 *     DNS server cannot block libuv's thread pool that sign-in also uses.
 *   - Circuit breaker stops all calls for 60s after repeated failures.
 *   - Drains/cancels Undici response bodies so keep-alive connections recycle.
 *   - Never forwards cookies, authorization headers, query strings, or PII.
 */
import * as dns from 'node:dns'
import * as net from 'node:net'
import { createLogger } from '@certified-app/shared'
import { APIError } from 'better-auth/api'
import { Agent, fetch as undiciFetch } from 'undici'

const logger = createLogger('auth:analytics')

export type AnalyticsEvent =
  | 'pageview'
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

export type AnalyticsProps = Record<
  string,
  string | number | boolean | undefined
>

/**
 * Minimal request shape accepted by {@link trackServerEvent} so callers can
 * pass an Express Request, a Fetch Request, or a lightweight headers object.
 */
export interface AnalyticsRequestLike {
  ip?: string
  path?: string
  headers?:
    | Record<string, string | string[] | undefined>
    | { get: (name: string) => string | null }
  socket?: { remoteAddress?: string }
}

export interface TrackServerEventOptions {
  /** Pre-parsed Plausible `/api/event` URL. When null/undefined, event is a no-op. */
  eventUrl: URL | null | undefined
  /** Site domain configured in Plausible (defaults to `AUTH_HOSTNAME`). */
  domain?: string
  /** Path reported to Plausible (query string is always stripped; defaults to `req.path` or `/`). */
  path?: string
  /** Safe categorical properties only (never PII; `undefined` values are omitted). */
  props?: AnalyticsProps
  /** Incoming request used solely for `user-agent` and client IP forwarding. */
  req?: AnalyticsRequestLike
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost'])
const EVENT_TIMEOUT_MS = 2_000

/*
 * Analytics gets its own connection pool whose DNS lookups use dns.Resolver
 * (c-ares, on the event loop) instead of the default dns.lookup(), which runs
 * on libuv's 4-thread pool and cannot be cancelled. A hanging DNS server for
 * the analytics host therefore cannot tie up threads that sign-in needs, and
 * the 1s resolver timeout fails the event fast.
 */
const resolver = new dns.Resolver({ timeout: 1_000, tries: 1 })
/** net-compatible lookup that resolves A records with c-ares, not getaddrinfo. */
export const lookupWithoutThreadPool: net.LookupFunction = (
  hostname,
  options,
  callback,
) => {
  if (hostname === 'localhost') hostname = '127.0.0.1'
  const literalFamily = net.isIP(hostname)
  if (literalFamily) {
    if (options.all) {
      callback(null, [{ address: hostname, family: literalFamily }])
    } else callback(null, hostname, literalFamily)
    return
  }
  resolver.resolve4(hostname, (err, addresses) => {
    if (err || !addresses[0]) {
      callback(err ?? new Error(`No A record for ${hostname}`), '', 4)
    } else if (options.all) {
      callback(
        null,
        addresses.map((address) => ({ address, family: 4 })),
      )
    } else {
      callback(null, addresses[0], 4)
    }
  })
}

const analyticsAgent = new Agent({
  connect: { lookup: lookupWithoutThreadPool },
})

export const MAX_IN_FLIGHT_EVENTS = 32

let inFlightEvents = 0

/*
 * Circuit breaker: during a Plausible outage, stop sending instead of opening
 * a new connection (and waiting up to 2s) for every sign-in event.
 *
 * After CIRCUIT_FAILURE_THRESHOLD consecutive failures (network error,
 * timeout, or 5xx) we send nothing for CIRCUIT_COOLDOWN_MS. When the cooldown
 * ends, exactly one probe event is let through: success closes the circuit,
 * failure starts another cooldown. Dropped events are only analytics.
 */
const CIRCUIT_FAILURE_THRESHOLD = 5
const CIRCUIT_COOLDOWN_MS = 60_000

let consecutiveFailures = 0
let circuitOpenUntil = 0
let probeInFlight = false

type CircuitPermit = 'closed' | 'probe'

/** Returns how this event may be sent, or null when it must be dropped. */
function acquireCircuit(): CircuitPermit | null {
  if (consecutiveFailures < CIRCUIT_FAILURE_THRESHOLD) return 'closed'
  if (probeInFlight || performance.now() < circuitOpenUntil) return null
  probeInFlight = true
  return 'probe'
}

function settleCircuit(success: boolean, permit: CircuitPermit): void {
  if (permit === 'probe') probeInFlight = false
  if (success) {
    if (consecutiveFailures >= CIRCUIT_FAILURE_THRESHOLD) {
      logger.info('Plausible reachable again: analytics circuit closed')
    }
    consecutiveFailures = 0
    return
  }
  consecutiveFailures++
  if (consecutiveFailures >= CIRCUIT_FAILURE_THRESHOLD) {
    circuitOpenUntil = performance.now() + CIRCUIT_COOLDOWN_MS
    if (consecutiveFailures === CIRCUIT_FAILURE_THRESHOLD) {
      logger.warn(
        { cooldownMs: CIRCUIT_COOLDOWN_MS },
        'Plausible keeps failing: analytics circuit open, dropping events',
      )
    }
  }
}

/** Test-only: reset in-flight and circuit state between test cases. */
export function resetAnalyticsStateForTests(): void {
  inFlightEvents = 0
  consecutiveFailures = 0
  circuitOpenUntil = 0
  probeInFlight = false
}

/**
 * Parses `PLAUSIBLE_SCRIPT_URL` and derives the matching `/api/event` endpoint
 * on the same origin. Returns `null` when unset or invalid.
 */
export function parsePlausibleEventUrl(
  raw: string | undefined = process.env.PLAUSIBLE_SCRIPT_URL,
): URL | null {
  const trimmed = raw?.trim()
  if (!trimmed) return null
  try {
    const scriptUrl = new URL(trimmed)
    const allowedProtocol =
      scriptUrl.protocol === 'https:' ||
      (scriptUrl.protocol === 'http:' && LOOPBACK_HOSTS.has(scriptUrl.hostname))
    if (!allowedProtocol || !scriptUrl.pathname.endsWith('.js')) return null
    return new URL('/api/event', scriptUrl.origin)
  } catch {
    return null
  }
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

function validIp(raw: string | undefined): string | undefined {
  if (!raw) return undefined
  const trimmed = raw.trim()
  if (!trimmed) return undefined
  return net.isIP(trimmed) !== 0 ? trimmed : undefined
}

/**
 * Extracts the client IP for Plausible's daily-salt visitor counting
 * (Plausible hashes and never stores raw IPs).
 *
 * Prefers Express's `req.ip` (which respects `app.set('trust proxy', 1)`),
 * falling back to the rightmost hop of `x-forwarded-for` only when `req.ip`
 * is absent (e.g. better-auth's Fetch `Request`), then `socket.remoteAddress`.
 */
export function extractClientIp(
  req?: AnalyticsRequestLike,
): string | undefined {
  if (!req) return undefined
  const fromExpress = validIp(req.ip)
  if (fromExpress) return fromExpress

  const forwarded = readHeader(req.headers, 'x-forwarded-for')
  if (forwarded) {
    const hops = forwarded.split(',')
    const rightmost = validIp(hops[hops.length - 1])
    if (rightmost) return rightmost
  }

  return validIp(req.socket?.remoteAddress)
}

function sanitizePath(rawPath: string | undefined): string {
  if (!rawPath) return '/'
  const withoutQuery = rawPath.split('?')[0]?.split('#')[0] ?? '/'
  if (!withoutQuery) return '/'
  return withoutQuery.startsWith('/') ? withoutQuery : `/${withoutQuery}`
}

function cleanProps(
  props: AnalyticsProps | undefined,
): Record<string, string | number | boolean> | undefined {
  if (!props) return undefined
  const cleaned: Record<string, string | number | boolean> = {}
  let hasKeys = false
  for (const [key, value] of Object.entries(props)) {
    if (value !== undefined) {
      cleaned[key] = value
      hasKeys = true
    }
  }
  return hasKeys ? cleaned : undefined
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
 * Records a Plausible event server-side without blocking or throwing into
 * the caller. No-ops when `eventUrl` is null, when in-flight requests hit
 * {@link MAX_IN_FLIGHT_EVENTS}, or while the circuit breaker is open.
 */
export function trackServerEvent(
  name: AnalyticsEvent,
  options: TrackServerEventOptions,
): void {
  try {
    const eventUrl = options.eventUrl
    if (!eventUrl) return

    if (inFlightEvents >= MAX_IN_FLIGHT_EVENTS) {
      logger.debug(
        { event: name, inFlightEvents },
        'Dropping Plausible event: in-flight cap reached',
      )
      return
    }

    const domain = (
      options.domain ||
      process.env.AUTH_HOSTNAME ||
      'auth.localhost'
    ).trim()
    const pathname = sanitizePath(options.path ?? options.req?.path)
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
      props?: Record<string, string | number | boolean>
    } = {
      name,
      url,
      domain,
    }
    const props = cleanProps(options.props)
    if (props) payload.props = props

    const permit = acquireCircuit()
    if (!permit) {
      logger.debug({ event: name }, 'Dropping Plausible event: circuit open')
      return
    }

    let pending: Promise<Response>
    try {
      pending = undiciFetch(eventUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        redirect: 'error',
        signal: AbortSignal.timeout(EVENT_TIMEOUT_MS),
        dispatcher: analyticsAgent,
      }) as unknown as Promise<Response>
    } catch (err) {
      settleCircuit(false, permit)
      throw err
    }

    // Count only once fetch has returned a promise, so a synchronous throw
    // above cannot leak an in-flight slot.
    inFlightEvents++
    void pending
      .then(
        (res) => {
          // Any HTTP answer below 500 proves Plausible is reachable; a 4xx
          // is our payload's problem, not an outage.
          settleCircuit(res.status < 500, permit)
          if (!res.ok) {
            logger.debug(
              { status: res.status, event: name },
              'Plausible server event rejected',
            )
          }
          return res.body?.cancel().catch(() => undefined)
        },
        (err: unknown) => {
          settleCircuit(false, permit)
          logger.debug({ err, event: name }, 'Plausible server event failed')
        },
      )
      .catch(() => undefined)
      .finally(() => {
        inFlightEvents = Math.max(0, inFlightEvents - 1)
      })
  } catch (err) {
    logger.debug({ err, event: name }, 'Plausible server event failed')
  }
}

/**
 * Convenience wrapper for route handlers holding an `AuthServiceContext` (or a
 * partial test mock). Reads the pre-parsed `plausibleEventUrl` and `hostname`.
 */
export function recordAnalyticsEvent(
  ctx: { plausibleEventUrl?: URL | null; config?: { hostname?: string } },
  name: AnalyticsEvent,
  req?: AnalyticsRequestLike,
  props?: AnalyticsProps,
): void {
  trackServerEvent(name, {
    eventUrl: ctx.plausibleEventUrl,
    domain: ctx.config?.hostname,
    props,
    req,
  })
}
