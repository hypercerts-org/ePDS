/**
 * Tests for installOperationalRoutes() — the /health and /tls-check routes
 * served in both pds-core modes.
 *
 * Handlers are captured from a stub `app.get` and called with mock req/res
 * objects, so no server or PDS is started.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { PDS } from '@atproto/pds'
import { installOperationalRoutes } from '../operational-routes.js'

const PDS_HOST = 'pds.example'
const AUTH_HOST = 'auth.pds.example'

type Handler = (req: unknown, res: unknown) => unknown

function makeRes() {
  const res = {
    statusCode: 200,
    body: undefined as unknown,
    status(code: number) {
      res.statusCode = code
      return res
    },
    json(body: unknown) {
      res.body = body
      return res
    },
  }
  return res
}

function setup(opts: { accounts?: string[]; getAccountError?: Error } = {}) {
  const routes = new Map<string, Handler>()
  const app = {
    get: vi.fn((path: string, handler: Handler) => {
      routes.set(path, handler)
    }),
  }
  const getAccount = vi.fn((handle: string) => {
    if (opts.getAccountError) return Promise.reject(opts.getAccountError)
    return Promise.resolve(
      opts.accounts?.includes(handle) ? { did: 'did:plc:abc' } : null,
    )
  })
  const pds = {
    app,
    ctx: {
      cfg: {
        service: { hostname: PDS_HOST },
        identity: { serviceHandleDomains: ['.pds.example'] },
      },
      accountManager: { getAccount },
    },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- partial PDS stub
  } as any as PDS
  installOperationalRoutes(pds, { authHostname: AUTH_HOST })
  return { app, routes, getAccount }
}

async function call(
  routes: Map<string, Handler>,
  path: string,
  query: Record<string, unknown> = {},
) {
  const handler = routes.get(path)
  if (!handler) throw new Error(`route not registered: ${path}`)
  const res = makeRes()
  await handler({ query }, res)
  return res
}

describe('installOperationalRoutes', () => {
  beforeEach(() => {
    vi.stubEnv('EPDS_VERSION', '1.2.3+test')
  })
  afterEach(() => {
    vi.unstubAllEnvs()
  })

  it('registers only GET /tls-check and GET /health', () => {
    const { app } = setup()
    expect(app.get.mock.calls.map(([path]) => path).sort()).toEqual([
      '/health',
      '/tls-check',
    ])
  })

  it('serves /health with the existing response shape', async () => {
    const { routes } = setup()
    const res = await call(routes, '/health')
    expect(res.statusCode).toBe(200)
    expect(res.body).toEqual({
      status: 'ok',
      service: 'epds',
      version: '1.2.3+test',
    })
  })

  describe('/tls-check', () => {
    it.each([undefined, '', ['a.pds.example', 'b.pds.example']])(
      'rejects a missing or malformed domain (%j)',
      async (domain) => {
        const { routes } = setup()
        const res = await call(routes, '/tls-check', { domain })
        expect(res.statusCode).toBe(400)
        expect(res.body).toMatchObject({ error: 'InvalidRequest' })
      },
    )

    it.each([PDS_HOST, AUTH_HOST])('approves %s unconditionally', async (d) => {
      const { routes, getAccount } = setup()
      const res = await call(routes, '/tls-check', { domain: d })
      expect(res.body).toEqual({ success: true })
      expect(getAccount).not.toHaveBeenCalled()
    })

    it('approves a hosted handle that has an account', async () => {
      const { routes, getAccount } = setup({ accounts: ['alice.pds.example'] })
      const res = await call(routes, '/tls-check', {
        domain: 'alice.pds.example',
      })
      expect(res.body).toEqual({ success: true })
      expect(getAccount).toHaveBeenCalledWith('alice.pds.example')
    })

    it('answers 404 for a hosted handle with no account', async () => {
      const { routes } = setup()
      const res = await call(routes, '/tls-check', {
        domain: 'nobody.pds.example',
      })
      expect(res.statusCode).toBe(404)
      expect(res.body).toMatchObject({ error: 'NotFound' })
    })

    it('answers 404 for a hosted domain that is not a valid handle', async () => {
      const { routes, getAccount } = setup()
      const res = await call(routes, '/tls-check', {
        domain: 'bad_handle!.pds.example',
      })
      expect(res.statusCode).toBe(404)
      expect(getAccount).not.toHaveBeenCalled()
    })

    it('rejects a domain this PDS does not host', async () => {
      const { routes } = setup()
      const res = await call(routes, '/tls-check', { domain: 'evil.example' })
      expect(res.statusCode).toBe(400)
      expect(res.body).toMatchObject({
        message: 'handles are not provided on this domain',
      })
    })

    it('answers 500 when the account lookup fails', async () => {
      const { routes } = setup({ getAccountError: new Error('db down') })
      const res = await call(routes, '/tls-check', {
        domain: 'alice.pds.example',
      })
      expect(res.statusCode).toBe(500)
      expect(res.body).toMatchObject({ error: 'InternalServerError' })
    })
  })
})
