import express from 'express'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { APIError } from 'better-auth/api'
import {
  ANALYTICS_EVENT_PATH,
  ANALYTICS_SCRIPT_PATH,
  extractClientIp,
  mapOtpFailureReason,
  parsePlausibleConfig,
  renderAnalyticsHeadTags,
  safeClientHost,
  trackServerEvent,
} from '../lib/analytics.js'
import { createAnalyticsRouter } from '../routes/analytics.js'
import { trackBetterAuthAfterHook } from '../better-auth.js'
import { listenOnLoopback } from './__helpers__/listen.js'

const SAMPLE_SCRIPT_URL = 'https://analytics.hypercerts.org/js/pa-test123.js'

const originalEnv = process.env.PLAUSIBLE_SCRIPT_URL
const originalHostname = process.env.AUTH_HOSTNAME

afterEach(() => {
  vi.restoreAllMocks()
  if (originalEnv === undefined) {
    delete process.env.PLAUSIBLE_SCRIPT_URL
  } else {
    process.env.PLAUSIBLE_SCRIPT_URL = originalEnv
  }
  if (originalHostname === undefined) {
    delete process.env.AUTH_HOSTNAME
  } else {
    process.env.AUTH_HOSTNAME = originalHostname
  }
})

describe('parsePlausibleConfig', () => {
  it('parses a valid HTTPS Plausible v3 script URL and derives /api/event', () => {
    const config = parsePlausibleConfig(SAMPLE_SCRIPT_URL)
    expect(config).not.toBeNull()
    expect(config?.scriptUrl.href).toBe(SAMPLE_SCRIPT_URL)
    expect(config?.eventUrl.href).toBe(
      'https://analytics.hypercerts.org/api/event',
    )
  })

  it('allows http on loopback hosts for local testing', () => {
    const config = parsePlausibleConfig('http://127.0.0.1:8000/js/pa-dev.js')
    expect(config?.eventUrl.href).toBe('http://127.0.0.1:8000/api/event')
  })

  it('rejects empty, non-js, non-https remote, and malformed values', () => {
    expect(parsePlausibleConfig(undefined)).toBeNull()
    expect(parsePlausibleConfig('   ')).toBeNull()
    expect(parsePlausibleConfig('not-a-url')).toBeNull()
    expect(
      parsePlausibleConfig('http://analytics.hypercerts.org/js/pa-test.js'),
    ).toBeNull()
    expect(
      parsePlausibleConfig('https://analytics.hypercerts.org/api/event'),
    ).toBeNull()
  })
})

describe('renderAnalyticsHeadTags', () => {
  it('returns empty string when PLAUSIBLE_SCRIPT_URL is unset', () => {
    delete process.env.PLAUSIBLE_SCRIPT_URL
    expect(renderAnalyticsHeadTags()).toBe('')
  })

  it('renders first-party script and bootstrap tags pointing to /m/s.js and /m/e', () => {
    const html = renderAnalyticsHeadTags(SAMPLE_SCRIPT_URL)
    expect(html).toContain(
      `<script async src="${ANALYTICS_SCRIPT_PATH}"></script>`,
    )
    expect(html).toContain(
      `plausible.init({endpoint:"${ANALYTICS_EVENT_PATH}"})`,
    )
    expect(html).not.toContain('analytics.hypercerts.org')
  })
})

describe('safeClientHost & extractClientIp & mapOtpFailureReason', () => {
  it('extracts only the hostname from client_id URLs', () => {
    expect(
      safeClientHost(
        'https://certified.app/oauth-client-metadata.json?foo=bar',
      ),
    ).toBe('certified.app')
    expect(safeClientHost('not-a-url')).toBeUndefined()
    expect(safeClientHost(null)).toBeUndefined()
  })

  it('extracts the first hop from x-forwarded-for before req.ip and socket', () => {
    expect(
      extractClientIp({
        headers: { 'x-forwarded-for': '203.0.113.10, 10.0.0.1' },
        ip: '10.0.0.1',
      }),
    ).toBe('203.0.113.10')
    expect(
      extractClientIp({
        headers: new Headers({ 'x-forwarded-for': '198.51.100.7' }),
      }),
    ).toBe('198.51.100.7')
    expect(extractClientIp({ ip: '192.0.2.5' })).toBe('192.0.2.5')
    expect(extractClientIp({ socket: { remoteAddress: '127.0.0.1' } })).toBe(
      '127.0.0.1',
    )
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
  it('no-ops when PLAUSIBLE_SCRIPT_URL is unset', () => {
    delete process.env.PLAUSIBLE_SCRIPT_URL
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
    trackServerEvent('OTP sent')
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('posts stripped path and headers without cookies or query strings', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(() =>
        Promise.resolve(new Response('ok', { status: 202 })),
      )

    trackServerEvent('Auth started', {
      domain: 'auth.certified.one',
      path: '/oauth/authorize?request_uri=urn:secret&login_hint=alice@example.com',
      props: { initial_step: 'email', client: 'certified.app' },
      scriptUrl: SAMPLE_SCRIPT_URL,
      req: {
        headers: {
          'user-agent': 'TestBrowser/1.0',
          'x-forwarded-for': '203.0.113.42',
          cookie: 'epds_auth_flow=secret-flow; better-auth.session=secret',
          authorization: 'Bearer secret',
        },
      },
    })

    await vi.waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledOnce()
    })

    const [url, init] = fetchSpy.mock.calls[0]
    expect(url instanceof URL ? url.href : (url as string)).toBe(
      'https://analytics.hypercerts.org/api/event',
    )
    expect(init?.method).toBe('POST')
    expect(init?.redirect).toBe('error')
    const headers = init?.headers as Record<string, string>
    expect(headers).toEqual({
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

  it('swallows upstream rejections and network errors without throwing', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.reject(new Error('network down')),
    )

    expect(() => {
      trackServerEvent('Sign out', {
        domain: 'auth.certified.one',
        scriptUrl: SAMPLE_SCRIPT_URL,
      })
    }).not.toThrow()
    await Promise.resolve()
  })
})

describe('trackBetterAuthAfterHook', () => {
  it('tracks OTP verified, OTP failed (4xx only), and Social sign-in started', async () => {
    process.env.PLAUSIBLE_SCRIPT_URL = SAMPLE_SCRIPT_URL
    const payloads: Array<Record<string, unknown>> = []
    vi.spyOn(globalThis, 'fetch').mockImplementation((_url, init) => {
      payloads.push(JSON.parse(init?.body as string) as Record<string, unknown>)
      return Promise.resolve(new Response('ok', { status: 202 }))
    })

    trackBetterAuthAfterHook(
      '/sign-in/email-otp',
      { token: 'abc' },
      { email: 'alice@example.com' },
      'auth.certified.one',
    )
    trackBetterAuthAfterHook(
      '/sign-in/email-otp',
      new APIError('BAD_REQUEST', { message: 'OTP expired' }),
      { email: 'alice@example.com' },
      'auth.certified.one',
    )
    // 5xx should not be recorded as a user OTP failure
    trackBetterAuthAfterHook(
      '/sign-in/email-otp',
      new APIError('INTERNAL_SERVER_ERROR', { message: 'boom' }),
      { email: 'alice@example.com' },
      'auth.certified.one',
    )
    trackBetterAuthAfterHook(
      '/sign-in/social',
      { url: 'https://accounts.google.com/...' },
      { provider: 'google' },
      'auth.certified.one',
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

describe('createAnalyticsRouter', () => {
  it('proxies /m/s.js and /m/e while stripping cookies and forwarding UA/IP', async () => {
    const upstreamRequests: Array<{
      url: string
      method: string
      headers: Record<string, string | string[] | undefined>
      body: string
    }> = []

    const upstreamApp = express()
    upstreamApp.use(express.text({ type: '*/*' }))
    upstreamApp.get('/js/pa-test.js', (req, res) => {
      upstreamRequests.push({
        url: req.url,
        method: req.method,
        headers: req.headers,
        body: '',
      })
      res.type('application/javascript').send('/* plausible */')
    })
    upstreamApp.post('/api/event', (req, res) => {
      upstreamRequests.push({
        url: req.url,
        method: req.method,
        headers: req.headers,
        body: typeof req.body === 'string' ? req.body : '',
      })
      res.status(202).type('text/plain').send('ok')
    })
    const upstream = await listenOnLoopback(upstreamApp)

    const config = parsePlausibleConfig(`${upstream.baseUrl}/js/pa-test.js`)
    expect(config).not.toBeNull()

    const app = express()
    app.set('trust proxy', 1)
    app.use(createAnalyticsRouter(config!))
    const server = await listenOnLoopback(app)

    try {
      const scriptRes = await fetch(
        `${server.baseUrl}${ANALYTICS_SCRIPT_PATH}`,
        {
          headers: { cookie: 'epds_auth_flow=secret' },
        },
      )
      expect(scriptRes.status).toBe(200)
      expect(scriptRes.headers.get('content-type')).toContain('javascript')
      expect(scriptRes.headers.get('cache-control')).toContain('max-age=3600')
      expect(await scriptRes.text()).toBe('/* plausible */')

      const eventBody = JSON.stringify({
        n: 'pageview',
        u: 'https://auth.certified.one/oauth/authorize',
        d: 'auth.certified.one',
      })
      const eventRes = await fetch(`${server.baseUrl}${ANALYTICS_EVENT_PATH}`, {
        method: 'POST',
        headers: {
          'content-type': 'text/plain',
          'user-agent': 'ProxyTest/1.0',
          'x-forwarded-for': '203.0.113.9',
          cookie: 'epds_auth_flow=secret; better-auth.session=secret',
        },
        body: eventBody,
      })
      expect(eventRes.status).toBe(202)
      expect(await eventRes.text()).toBe('ok')

      expect(upstreamRequests).toHaveLength(2)
      expect(upstreamRequests[0].headers.cookie).toBeUndefined()
      expect(upstreamRequests[1].headers.cookie).toBeUndefined()
      expect(upstreamRequests[1].headers['user-agent']).toBe('ProxyTest/1.0')
      expect(upstreamRequests[1].headers['x-forwarded-for']).toBe('203.0.113.9')
      expect(upstreamRequests[1].body).toBe(eventBody)

      const emptyEventRes = await fetch(
        `${server.baseUrl}${ANALYTICS_EVENT_PATH}`,
        {
          method: 'POST',
          headers: { 'content-type': 'text/plain' },
          body: '',
        },
      )
      expect(emptyEventRes.status).toBe(400)
    } finally {
      await server.close()
      await upstream.close()
    }
  })

  it('returns 502 when the upstream Plausible instance returns an error', async () => {
    const upstreamApp = express()
    upstreamApp.get('/js/pa-fail.js', (_req, res) => {
      res.status(500).send('error')
    })
    const upstream = await listenOnLoopback(upstreamApp)
    const config = parsePlausibleConfig(`${upstream.baseUrl}/js/pa-fail.js`)
    const app = express()
    app.use(createAnalyticsRouter(config!))
    const server = await listenOnLoopback(app)

    try {
      const res = await fetch(`${server.baseUrl}${ANALYTICS_SCRIPT_PATH}`)
      expect(res.status).toBe(502)
    } finally {
      await server.close()
      await upstream.close()
    }
  })
})
