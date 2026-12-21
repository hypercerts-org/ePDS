/**
 * Integration tests for installOperationalRoutes() — the /health and
 * /tls-check routes served in both pds-core modes.
 *
 * Routes are mounted on a real Express app and called over loopback HTTP so
 * route dispatch and query parsing match production. Only the PDS account
 * manager is stubbed.
 */
import type { AddressInfo } from 'node:net'
import type { Express } from 'express'
import express from 'express'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { PDS } from '@atproto/pds'
import { installOperationalRoutes } from '../operational-routes.js'

const PDS_HOST = 'pds.example'
const AUTH_HOST = 'auth.pds.example'

type StartedServer = {
  baseUrl: string
  getAccount: ReturnType<typeof vi.fn>
  close: () => Promise<void>
}

async function startServer(
  opts: { accounts?: string[]; getAccountError?: Error } = {},
): Promise<StartedServer> {
  const getAccount = vi.fn((handle: string) => {
    if (opts.getAccountError) return Promise.reject(opts.getAccountError)
    return Promise.resolve(
      opts.accounts?.includes(handle) ? { did: 'did:plc:abc' } : null,
    )
  })
  const app: Express = express()
  const pds = {
    app,
    ctx: {
      cfg: {
        service: { hostname: PDS_HOST },
        identity: { serviceHandleDomains: ['.pds.example'] },
      },
      accountManager: { getAccount },
    },
  } as unknown as PDS
  installOperationalRoutes(pds, { authHostname: AUTH_HOST })

  const server = await new Promise<ReturnType<Express['listen']>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => {
      resolve(s)
    })
  })
  return {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    getAccount,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => {
          if (err) reject(err)
          else resolve()
        })
      }),
  }
}

describe('installOperationalRoutes', () => {
  let started: StartedServer | undefined

  beforeEach(() => {
    vi.stubEnv('EPDS_VERSION', '1.2.3+test')
  })

  afterEach(async () => {
    await started?.close()
    started = undefined
    vi.unstubAllEnvs()
  })

  async function server(
    opts: Parameters<typeof startServer>[0] = {},
  ): Promise<StartedServer> {
    started = await startServer(opts)
    return started
  }

  it('serves /health with the existing response shape', async () => {
    const { baseUrl } = await server()
    const res = await fetch(`${baseUrl}/health`)
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({
      status: 'ok',
      service: 'epds',
      version: '1.2.3+test',
    })
  })

  describe('/tls-check', () => {
    it.each([
      ['missing', '/tls-check'],
      ['empty', '/tls-check?domain='],
      ['repeated', '/tls-check?domain=a.pds.example&domain=b.pds.example'],
    ])('rejects a %s domain', async (_label, path) => {
      const { baseUrl } = await server()
      const res = await fetch(`${baseUrl}${path}`)
      expect(res.status).toBe(400)
      expect(await res.json()).toMatchObject({ error: 'InvalidRequest' })
    })

    it.each([PDS_HOST, AUTH_HOST])('approves %s unconditionally', async (d) => {
      const { baseUrl, getAccount } = await server()
      const res = await fetch(`${baseUrl}/tls-check?domain=${d}`)
      expect(await res.json()).toEqual({ success: true })
      expect(getAccount).not.toHaveBeenCalled()
    })

    it('approves a hosted handle that has an account', async () => {
      const { baseUrl, getAccount } = await server({
        accounts: ['alice.pds.example'],
      })
      const res = await fetch(`${baseUrl}/tls-check?domain=alice.pds.example`)
      expect(await res.json()).toEqual({ success: true })
      expect(getAccount).toHaveBeenCalledWith('alice.pds.example')
    })

    it('answers 404 for a hosted handle with no account', async () => {
      const { baseUrl } = await server()
      const res = await fetch(`${baseUrl}/tls-check?domain=nobody.pds.example`)
      expect(res.status).toBe(404)
      expect(await res.json()).toMatchObject({ error: 'NotFound' })
    })

    it('answers 404 for a hosted domain that is not a valid handle', async () => {
      const { baseUrl, getAccount } = await server()
      const res = await fetch(
        `${baseUrl}/tls-check?domain=bad_handle!.pds.example`,
      )
      expect(res.status).toBe(404)
      expect(getAccount).not.toHaveBeenCalled()
    })

    it('rejects a domain this PDS does not host', async () => {
      const { baseUrl } = await server()
      const res = await fetch(`${baseUrl}/tls-check?domain=evil.example`)
      expect(res.status).toBe(400)
      expect(await res.json()).toMatchObject({
        message: 'handles are not provided on this domain',
      })
    })

    it('answers 500 when the account lookup fails', async () => {
      const { baseUrl } = await server({
        getAccountError: new Error('db down'),
      })
      const res = await fetch(`${baseUrl}/tls-check?domain=alice.pds.example`)
      expect(res.status).toBe(500)
      expect(await res.json()).toMatchObject({ error: 'InternalServerError' })
    })
  })
})
