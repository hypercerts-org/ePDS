import * as dns from 'node:dns'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { APIError } from 'better-auth/api'
import {
  MAX_IN_FLIGHT_EVENTS,
  extractClientIp,
  lookupWithoutThreadPool,
  mapOtpFailureReason,
  parsePlausibleEventUrl,
  resetAnalyticsStateForTests,
  safeClientHost,
  trackServerEvent,
} from '../lib/analytics.js'
import { knownSocialProvider } from '../lib/social-sign-in-error.js'
import { trackBetterAuthAfterHook } from '../better-auth.js'
import type * as Undici from 'undici'

// Route analytics' undici fetch through globalThis.fetch so tests can spy on it.
vi.mock('undici', async (importOriginal) => ({
  ...(await importOriginal<typeof Undici>()),
  fetch: (...args: Parameters<typeof fetch>) => globalThis.fetch(...args),
}))

const SAMPLE_SCRIPT_URL = 'https://analytics.hypercerts.org/js/pa-test123.js'
const SAMPLE_EVENT_URL = new URL('https://analytics.hypercerts.org/api/event')

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllEnvs()
  vi.useRealTimers()
  resetAnalyticsStateForTests()
})

describe('parsePlausibleEventUrl', () => {
  it('derives /api/event from a valid HTTPS Plausible v3 script URL', () => {
    const eventUrl = parsePlausibleEventUrl(SAMPLE_SCRIPT_URL)
    expect(eventUrl?.href).toBe('https://analytics.hypercerts.org/api/event')
  })

  it('allows http on loopback hosts for local testing', () => {
    const eventUrl = parsePlausibleEventUrl(
      'http://127.0.0.1:8000/js/pa-dev.js',
    )
    expect(eventUrl?.href).toBe('http://127.0.0.1:8000/api/event')
  })

  it('rejects empty, non-js, remote http, and malformed values', () => {
    // undefined falls back to process.env, so clear any inherited value.
    vi.stubEnv('PLAUSIBLE_SCRIPT_URL', undefined)
    expect(parsePlausibleEventUrl(undefined)).toBeNull()
    expect(parsePlausibleEventUrl('   ')).toBeNull()
    expect(parsePlausibleEventUrl('not-a-url')).toBeNull()
    expect(
      parsePlausibleEventUrl('http://analytics.hypercerts.org/js/pa-test.js'),
    ).toBeNull()
    expect(
      parsePlausibleEventUrl('https://analytics.hypercerts.org/api/event'),
    ).toBeNull()
  })
})

describe('safeClientHost, knownSocialProvider, extractClientIp, mapOtpFailureReason', () => {
  it('extracts only the hostname from client_id URLs', () => {
    expect(
      safeClientHost(
        'https://certified.app/oauth-client-metadata.json?foo=bar',
      ),
    ).toBe('certified.app')
    expect(safeClientHost('not-a-url')).toBeUndefined()
    expect(safeClientHost(null)).toBeUndefined()
  })

  it('allowlists only known social provider identifiers', () => {
    expect(knownSocialProvider('google')).toBe('google')
    expect(knownSocialProvider('evil-provider')).toBeUndefined()
    expect(knownSocialProvider(undefined)).toBeUndefined()
  })

  it('prefers Express req.ip over spoofable leftmost x-forwarded-for', () => {
    expect(
      extractClientIp({
        ip: '198.51.100.25',
        headers: { 'x-forwarded-for': '1.2.3.4, 198.51.100.25' },
      }),
    ).toBe('198.51.100.25')
  })

  it('falls back to rightmost valid x-forwarded-for hop when req.ip is absent', () => {
    expect(
      extractClientIp({
        headers: new Headers({
          'x-forwarded-for': '203.0.113.1, 198.51.100.7',
        }),
      }),
    ).toBe('198.51.100.7')
    expect(
      extractClientIp({
        headers: { 'x-forwarded-for': 'not-an-ip' },
        socket: { remoteAddress: '127.0.0.1' },
      }),
    ).toBe('127.0.0.1')
    expect(extractClientIp(undefined)).toBeUndefined()
  })

  it('maps better-auth OTP APIError reasons to low-cardinality labels', () => {
    expect(
      mapOtpFailureReason(
        new APIError('BAD_REQUEST', { message: 'OTP expired' }),
      ),
    ).toBe('expired')
    expect(
      mapOtpFailureReason(
        new APIError('BAD_REQUEST', { message: 'Invalid OTP' }),
      ),
    ).toBe('invalid')
    expect(
      mapOtpFailureReason(
        new APIError('FORBIDDEN', { message: 'Too many attempts' }),
      ),
    ).toBe('too_many_attempts')
    expect(
      mapOtpFailureReason(
        new APIError('BAD_REQUEST', { message: 'Something else' }),
      ),
    ).toBe('other')
    expect(mapOtpFailureReason(new Error('boom'))).toBe('other')
  })
})

describe('trackServerEvent', () => {
  it('no-ops when eventUrl is null', () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
    trackServerEvent('OTP sent', { eventUrl: null })
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('strips query strings, omits undefined props, strips cookies, and cancels response body', async () => {
    const cancelSpy = vi.fn(() => Promise.resolve())
    const fakeResponse = {
      ok: true,
      status: 202,
      body: { cancel: cancelSpy },
    } as unknown as Response
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(() => Promise.resolve(fakeResponse))

    trackServerEvent('Auth started', {
      eventUrl: SAMPLE_EVENT_URL,
      domain: 'auth.certified.one',
      path: '/oauth/authorize?request_uri=urn:secret&login_hint=alice@example.com',
      props: {
        initial_step: 'email',
        client: 'certified.app',
        omitted: undefined,
      },
      req: {
        ip: '203.0.113.42',
        headers: {
          'user-agent': 'TestBrowser/1.0',
          'x-forwarded-for': '1.2.3.4, 203.0.113.42',
          cookie: 'epds_auth_flow=secret-flow; better-auth.session=secret',
          authorization: 'Bearer secret',
        },
      },
    })

    await vi.waitFor(() => {
      expect(cancelSpy).toHaveBeenCalledOnce()
    })

    const [url, init] = fetchSpy.mock.calls[0]
    expect(url instanceof URL ? url.href : (url as string)).toBe(
      'https://analytics.hypercerts.org/api/event',
    )
    expect(init?.method).toBe('POST')
    expect(init?.redirect).toBe('error')
    expect(init?.headers).toEqual({
      'content-type': 'application/json',
      'user-agent': 'TestBrowser/1.0',
      'x-forwarded-for': '203.0.113.42',
    })
    expect(JSON.parse(init?.body as string)).toEqual({
      name: 'Auth started',
      url: 'https://auth.certified.one/oauth/authorize',
      domain: 'auth.certified.one',
      props: { initial_step: 'email', client: 'certified.app' },
    })
  })

  it('drops excess events immediately once MAX_IN_FLIGHT_EVENTS is reached', async () => {
    const resolvers: Array<() => void> = []
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(
      () =>
        new Promise<Response>((resolve) => {
          resolvers.push(() => {
            resolve(new Response('ok', { status: 202 }))
          })
        }),
    )

    for (let i = 0; i < MAX_IN_FLIGHT_EVENTS + 5; i++) {
      trackServerEvent('pageview', {
        eventUrl: SAMPLE_EVENT_URL,
        domain: 'auth.certified.one',
        path: '/oauth/authorize',
      })
    }

    expect(fetchSpy).toHaveBeenCalledTimes(MAX_IN_FLIGHT_EVENTS)

    for (const resolve of resolvers) resolve()
    await vi.waitFor(() => {
      trackServerEvent('Sign out', {
        eventUrl: SAMPLE_EVENT_URL,
        domain: 'auth.certified.one',
        path: '/account/logout',
      })
      expect(fetchSpy).toHaveBeenCalledTimes(MAX_IN_FLIGHT_EVENTS + 1)
    })
  })

  it('never throws synchronously even when request getters or fetch throw', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() => {
      throw new Error('sync fetch failure')
    })

    expect(() => {
      trackServerEvent('Sign out', {
        eventUrl: SAMPLE_EVENT_URL,
        domain: 'auth.certified.one',
        req: {
          headers: {
            get: () => {
              throw new Error('bad headers')
            },
          },
        },
      })
    }).not.toThrow()

    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.reject(new Error('network down')),
    )
    expect(() => {
      trackServerEvent('Sign out', {
        eventUrl: SAMPLE_EVENT_URL,
        domain: 'auth.certified.one',
      })
    }).not.toThrow()
    await Promise.resolve()
  })
})

describe('trackServerEvent circuit breaker', () => {
  const send = () => {
    trackServerEvent('pageview', {
      eventUrl: SAMPLE_EVENT_URL,
      domain: 'auth.certified.one',
      path: '/oauth/authorize',
    })
  }

  /** Sends one event and waits until its outcome has been recorded. */
  async function sendAndSettle(spy: { mock: { results: unknown[] } }) {
    const before = spy.mock.results.length
    send()
    if (spy.mock.results.length === before) return
    const result = spy.mock.results[before] as { value: Promise<unknown> }
    await result.value.catch(() => undefined)
    await new Promise((resolve) => setImmediate(resolve))
  }

  it('opens after 5 consecutive failures, then lets a single probe through after the cooldown', async () => {
    vi.useFakeTimers({ toFake: ['performance'] })
    let fail = true
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(() =>
        fail
          ? Promise.reject(new Error('getaddrinfo EAI_AGAIN'))
          : Promise.resolve(new Response(null, { status: 202 })),
      )

    for (let i = 0; i < 5; i++) await sendAndSettle(fetchSpy)
    expect(fetchSpy).toHaveBeenCalledTimes(5)

    // Open: further events are dropped without touching the network.
    for (let i = 0; i < 10; i++) send()
    expect(fetchSpy).toHaveBeenCalledTimes(5)

    // After the cooldown, a failed probe re-opens the circuit.
    vi.advanceTimersByTime(60_000)
    await sendAndSettle(fetchSpy)
    expect(fetchSpy).toHaveBeenCalledTimes(6)
    send()
    expect(fetchSpy).toHaveBeenCalledTimes(6)

    // A successful probe closes it again.
    vi.advanceTimersByTime(60_000)
    fail = false
    await sendAndSettle(fetchSpy)
    send()
    send()
    expect(fetchSpy).toHaveBeenCalledTimes(9)
  })

  it('allows only one probe at a time while half-open', async () => {
    vi.useFakeTimers({ toFake: ['performance'] })
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(() => Promise.reject(new Error('timeout')))
    for (let i = 0; i < 5; i++) await sendAndSettle(fetchSpy)

    vi.advanceTimersByTime(60_000)
    fetchSpy.mockImplementation(() => new Promise<Response>(() => undefined))
    send()
    send()
    send()
    expect(fetchSpy).toHaveBeenCalledTimes(6)
  })

  it('does not leak an in-flight slot when fetch throws synchronously', () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(() => {
      throw new Error('sync fetch failure')
    })
    send()
    fetchSpy.mockImplementation(() => new Promise<Response>(() => undefined))
    for (let i = 0; i < MAX_IN_FLIGHT_EVENTS; i++) send()
    expect(fetchSpy).toHaveBeenCalledTimes(MAX_IN_FLIGHT_EVENTS + 1)
  })

  it('treats 4xx as reachable and 5xx as a failure', async () => {
    let status = 400
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(() => Promise.resolve(new Response(null, { status })))
    for (let i = 0; i < 10; i++) await sendAndSettle(fetchSpy)
    expect(fetchSpy).toHaveBeenCalledTimes(10)

    status = 503
    for (let i = 0; i < 5; i++) await sendAndSettle(fetchSpy)
    send()
    expect(fetchSpy).toHaveBeenCalledTimes(15)
  })
})

describe('lookupWithoutThreadPool', () => {
  const lookup = (hostname: string, all: boolean) =>
    new Promise<unknown[]>((resolve) => {
      lookupWithoutThreadPool(hostname, { all }, (...args) => {
        resolve(args)
      })
    })

  it('answers IP literals and localhost without any DNS query', async () => {
    const resolve4 = vi.spyOn(dns.Resolver.prototype, 'resolve4')
    expect(await lookup('localhost', false)).toEqual([null, '127.0.0.1', 4])
    expect(await lookup('::1', true)).toEqual([
      null,
      [{ address: '::1', family: 6 }],
    ])
    expect(resolve4).not.toHaveBeenCalled()
  })

  it('resolves hostnames with dns.Resolver (c-ares)', async () => {
    const resolve4 = vi
      .spyOn(dns.Resolver.prototype, 'resolve4')
      .mockImplementation(((_host: string, cb: (...a: unknown[]) => void) => {
        cb(null, ['203.0.113.7'])
      }) as never)
    expect(await lookup('analytics.example', false)).toEqual([
      null,
      '203.0.113.7',
      4,
    ])
    expect(await lookup('analytics.example', true)).toEqual([
      null,
      [{ address: '203.0.113.7', family: 4 }],
    ])

    resolve4.mockImplementation(((
      _host: string,
      cb: (...a: unknown[]) => void,
    ) => {
      cb(new Error('ETIMEOUT'), [])
    }) as never)
    const [err] = await lookup('analytics.example', false)
    expect(err).toBeInstanceOf(Error)
    expect(resolve4).toHaveBeenCalledTimes(3)
  })
})

describe('trackBetterAuthAfterHook', () => {
  it('skips programmatic calls with no request context', () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
    trackBetterAuthAfterHook(
      '/sign-in/email-otp',
      { token: 'abc' },
      { email: 'alice@example.com' },
      'auth.certified.one',
      SAMPLE_EVENT_URL,
      undefined,
    )
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('tracks OTP verified, OTP failed (4xx only), and Social sign-in started for browser requests', async () => {
    const payloads: Array<Record<string, unknown>> = []
    vi.spyOn(globalThis, 'fetch').mockImplementation((_url, init) => {
      payloads.push(JSON.parse(init?.body as string) as Record<string, unknown>)
      return Promise.resolve(new Response('ok', { status: 202 }))
    })
    const browserReq = {
      headers: new Headers({
        'user-agent': 'TestBrowser/1.0',
        'x-forwarded-for': '203.0.113.10',
      }),
    }

    trackBetterAuthAfterHook(
      '/sign-in/email-otp',
      { token: 'abc' },
      { email: 'alice@example.com' },
      'auth.certified.one',
      SAMPLE_EVENT_URL,
      browserReq,
    )
    trackBetterAuthAfterHook(
      '/sign-in/email-otp',
      new APIError('BAD_REQUEST', { message: 'OTP expired' }),
      { email: 'alice@example.com' },
      'auth.certified.one',
      SAMPLE_EVENT_URL,
      browserReq,
    )
    // 5xx should not be recorded as a user OTP failure
    trackBetterAuthAfterHook(
      '/sign-in/email-otp',
      new APIError('INTERNAL_SERVER_ERROR', { message: 'boom' }),
      { email: 'alice@example.com' },
      'auth.certified.one',
      SAMPLE_EVENT_URL,
      browserReq,
    )
    trackBetterAuthAfterHook(
      '/sign-in/social',
      { url: 'https://accounts.google.com/...' },
      { provider: 'google' },
      'auth.certified.one',
      SAMPLE_EVENT_URL,
      browserReq,
    )

    await vi.waitFor(() => {
      expect(payloads).toHaveLength(3)
    })

    expect(payloads[0]).toMatchObject({
      name: 'OTP verified',
      url: 'https://auth.certified.one/api/auth/sign-in/email-otp',
    })
    expect(payloads[1]).toMatchObject({
      name: 'OTP failed',
      props: { reason: 'expired' },
    })
    expect(payloads[2]).toMatchObject({
      name: 'Social sign-in started',
      props: { provider: 'google' },
    })
  })
})
