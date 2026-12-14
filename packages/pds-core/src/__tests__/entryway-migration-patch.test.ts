/**
 * Guards the pnpm patch on @atproto/pds (patches/@atproto__pds@<ver>.patch),
 * a port of upstream PR bluesky-social/atproto#5831.
 *
 * Boots a real PDS in entryway mode and checks both patched files:
 * - createAccount: only the entryway can create an account for an existing DID
 *   without a PLC operation, and it gets the keys reserved for that DID.
 * - getRecommendedDidCredentials: no rotationKeys for did:web.
 *
 * These tests fail if the patch stops applying or loses a hunk. After upstream
 * ships the change they stay as regression tests; the reserved-keys case only
 * holds while the patch's fallback exists.
 */
import * as crypto from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { Secp256k1Keypair } from '@atproto/crypto'
import { PDS, envToCfg, envToSecrets } from '@atproto/pds'
import { createServiceJwt } from '@atproto/xrpc-server'
import { SignJWT } from 'jose'
import type { DidString } from '@atproto/syntax'

const ENTRYWAY_DID = 'did:web:entryway.test'
const PDS_DID = 'did:web:pds.test'
const CREATE_ACCOUNT = 'com.atproto.server.createAccount'
const RESERVE_SIGNING_KEY = 'com.atproto.server.reserveSigningKey'
const RESERVE_KEM_KEY = 'com.atproto.server.reserveKemKey'

/**
 * A well-formed did:plc: the patch branches on isDidPlc(), which needs exactly
 * 24 base32 characters (a-z, 2-7). `label` must stay within that alphabet.
 */
function plcDid(label: string): DidString<'plc'> {
  return `did:plc:${label.padEnd(24, '2')}`
}

/**
 * The entryway's JWT signing key, in both forms the token libraries need:
 * an atproto Keypair for service JWTs and a KeyObject for jose.
 */
interface EntrywayKey {
  keypair: Secp256k1Keypair
  keyObject: crypto.KeyObject
}

async function createEntrywayKey(): Promise<EntrywayKey> {
  const { privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'secp256k1',
  })
  const { d } = privateKey.export({ format: 'jwk' })
  if (!d) throw new Error('secp256k1 JWK export is missing "d"')
  const keypair = await Secp256k1Keypair.import(Buffer.from(d, 'base64url'))
  return { keypair, keyObject: privateKey }
}

/** A service JWT as the entryway sends it for server-to-server calls. */
function entrywayJwt(key: EntrywayKey, lxm = CREATE_ACCOUNT): Promise<string> {
  return createServiceJwt({
    iss: ENTRYWAY_DID,
    aud: PDS_DID,
    lxm,
    keypair: key.keypair,
  })
}

/**
 * The access token an entryway-fronted PDS expects from a user: signed by the
 * entryway, not by the PDS itself.
 */
function entrywayAccessToken(key: EntrywayKey, did: string): Promise<string> {
  return new SignJWT({ scope: 'com.atproto.access' })
    .setProtectedHeader({ alg: 'ES256K', typ: 'at+jwt' })
    .setSubject(did)
    .setAudience(PDS_DID)
    .setIssuedAt()
    .setExpirationTime('60s')
    .sign(key.keyObject)
}

describe('@atproto/pds entryway migration patch (atproto#5831)', () => {
  let pds: PDS | undefined
  let url: string
  let dataDir: string | undefined
  let entrywayKey: EntrywayKey

  function runningPds(): PDS {
    if (!pds) throw new Error('PDS did not start; see the beforeAll failure')
    return pds
  }

  beforeAll(async () => {
    dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'epds-entryway-'))
    entrywayKey = await createEntrywayKey()
    const entrywayRotationKey = await Secp256k1Keypair.create()
    const pdsRotationKey = await Secp256k1Keypair.create({ exportable: true })
    // Explicit config, not readEnv(): a PDS_* variable in the developer's
    // shell (e.g. PDS_ENTRYWAY_REQUIRE_SERVICE_AUTH) must not change which
    // guard rejects a request.
    const cfg = envToCfg({
      port: 0,
      hostname: 'pds.test',
      serviceDid: PDS_DID,
      dataDirectory: dataDir,
      blobstoreDiskLocation: path.join(dataDir, 'blobs'),
      didPlcUrl: 'http://127.0.0.1:1',
      bskyAppViewUrl: undefined,
      bskyAppViewDid: undefined,
      crawlers: [],
      serviceHandleDomains: ['.test'],
      entrywayUrl: 'https://entryway.test',
      entrywayDid: ENTRYWAY_DID,
      entrywayJwtVerifyKeyK256PublicKeyHex:
        entrywayKey.keypair.publicKeyStr('hex'),
      entrywayPlcRotationKey: entrywayRotationKey.did(),
    })
    const secrets = envToSecrets({
      adminPassword: 'admin-pass',
      jwtSecret: 'jwt-secret',
      plcRotationKeyK256PrivateKeyHex: Buffer.from(
        await pdsRotationKey.export(),
      ).toString('hex'),
    })
    pds = await PDS.create(cfg, secrets)
    await pds.start()
    const address = pds.server?.address()
    if (!address || typeof address === 'string') {
      throw new Error('PDS did not bind to a TCP port')
    }
    url = `http://127.0.0.1:${address.port}`
  }, 60_000)

  afterAll(async () => {
    // beforeAll may have failed before creating the PDS or the data directory.
    try {
      await pds?.destroy()
    } finally {
      if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true })
    }
  })

  async function post(nsid: string, body: object, token?: string) {
    return fetch(`${url}/xrpc/${nsid}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
    })
  }

  async function createAccount(body: object, token?: string) {
    return post(CREATE_ACCOUNT, body, token)
  }

  /** Migrate `did` in as the entryway does, and fail loudly if it is refused. */
  async function migrateAccount(did: DidString, handle: string) {
    const res = await createAccount(
      { did, handle },
      await entrywayJwt(entrywayKey),
    )
    expect(res.status).toBe(200)
  }

  async function reserveKey(
    nsid: string,
    did: DidString,
  ): Promise<Record<string, string>> {
    const res = await post(nsid, { did }, await entrywayJwt(entrywayKey, nsid))
    expect(res.status).toBe(200)
    return (await res.json()) as Record<string, string>
  }

  async function getRecommendedDidCredentials(did: string) {
    const res = await fetch(
      `${url}/xrpc/com.atproto.identity.getRecommendedDidCredentials`,
      {
        headers: {
          authorization: `Bearer ${await entrywayAccessToken(entrywayKey, did)}`,
        },
      },
    )
    expect(res.status).toBe(200)
    return (await res.json()) as {
      rotationKeys?: string[]
      verificationMethods: Record<string, string>
    }
  }

  describe('createAccount', () => {
    it('creates a deactivated account for a DID without a plcOp', async () => {
      const did = plcDid('migrating')
      await migrateAccount(did, 'migrated.test')

      const account = await runningPds().ctx.accountManager.getAccount(did, {
        includeDeactivated: true,
      })
      expect(account?.handle).toBe('migrated.test')
      expect(account?.email).toBeNull()
      expect(account?.deactivatedAt).toBeTruthy()
    })

    it('gives the account the keys the entryway reserved for the DID', async () => {
      // The entryway's DID operation names the reserved keys. A fresh key pair
      // here would break the move later (IncorrectKemKey).
      const did = plcDid('reservedkeys')
      const { signingKey } = await reserveKey(RESERVE_SIGNING_KEY, did)
      const { kemKey } = await reserveKey(RESERVE_KEM_KEY, did)

      await migrateAccount(did, 'reserved.test')

      const { actorStore } = runningPds().ctx
      expect((await actorStore.keypair(did)).did()).toBe(signingKey)
      expect((await actorStore.kemKeypair(did))?.did()).toBe(kemKey)
    })

    it('rejects a request without the entryway service JWT', async () => {
      const did = plcDid('noauth')
      const res = await createAccount({ did, handle: 'noauth.test' })
      expect(res.status).toBe(401)
      const account = await runningPds().ctx.accountManager.getAccount(did, {
        includeDeactivated: true,
      })
      expect(account).toBeNull()
    })
  })

  describe('getRecommendedDidCredentials', () => {
    it('recommends no rotation keys for a did:web account', async () => {
      const did: DidString = 'did:web:rotationweb.example.test'
      await migrateAccount(did, 'rotationweb.test')

      const creds = await getRecommendedDidCredentials(did)
      expect(creds).not.toHaveProperty('rotationKeys')
      expect(creds.verificationMethods).toHaveProperty('atproto')
    })
  })
})
