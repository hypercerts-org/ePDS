/**
 * Tests for resolveEpdsMode() and assertEntrywayEnv().
 *
 * Both take an env object, so nothing here touches process.env.
 */
import { describe, it, expect } from 'vitest'
import {
  ENTRYWAY_REQUIRED_ENV,
  assertEntrywayEnv,
  resolveEpdsMode,
} from '../lib/epds-mode.js'

const VALID_ENTRYWAY_ENV: NodeJS.ProcessEnv = {
  PDS_ENTRYWAY_URL: 'https://entryway.example',
  PDS_ENTRYWAY_DID: 'did:web:entryway.example',
  PDS_ENTRYWAY_JWT_VERIFY_KEY_K256_PUBLIC_KEY_HEX: '02abcdef',
  PDS_ENTRYWAY_PLC_ROTATION_KEY: 'did:key:zQ3shexample',
}

function messageOf(fn: () => void): string {
  try {
    fn()
  } catch (err) {
    return (err as Error).message
  }
  throw new Error('expected the function to throw')
}

describe('resolveEpdsMode', () => {
  it('defaults to epds when EPDS_MODE is unset', () => {
    expect(resolveEpdsMode({})).toBe('epds')
  })

  it.each(['', '   '])('defaults to epds when EPDS_MODE is %j', (value) => {
    expect(resolveEpdsMode({ EPDS_MODE: value })).toBe('epds')
  })

  it.each(['epds', 'entryway'] as const)('accepts %s', (mode) => {
    expect(resolveEpdsMode({ EPDS_MODE: mode })).toBe(mode)
  })

  it('ignores surrounding whitespace', () => {
    expect(resolveEpdsMode({ EPDS_MODE: ' entryway\n' })).toBe('entryway')
  })

  it.each(['entrway', 'Entryway', 'EPDS', 'stock', 'true'])(
    'rejects %j with an error naming EPDS_MODE and the allowed values',
    (value) => {
      expect(() => resolveEpdsMode({ EPDS_MODE: value })).toThrow(
        /Invalid EPDS_MODE .*Allowed values: "epds", "entryway"/,
      )
      expect(() => resolveEpdsMode({ EPDS_MODE: value })).toThrow(
        JSON.stringify(value),
      )
    },
  )

  it('does not fall back to epds on an invalid value', () => {
    // A typo that silently ran the full ePDS stack would defeat the switch.
    expect(() => resolveEpdsMode({ EPDS_MODE: 'entrway' })).toThrow()
  })
})

describe('assertEntrywayEnv', () => {
  it('accepts a complete Entryway configuration', () => {
    expect(() => {
      assertEntrywayEnv(VALID_ENTRYWAY_ENV)
    }).not.toThrow()
  })

  it('requires exactly the four documented Entryway settings', () => {
    expect([...ENTRYWAY_REQUIRED_ENV]).toEqual([
      'PDS_ENTRYWAY_URL',
      'PDS_ENTRYWAY_DID',
      'PDS_ENTRYWAY_JWT_VERIFY_KEY_K256_PUBLIC_KEY_HEX',
      'PDS_ENTRYWAY_PLC_ROTATION_KEY',
    ])
  })

  it('rejects an empty environment rather than starting standalone', () => {
    expect(() => {
      assertEntrywayEnv({})
    }).toThrow(/Refusing to start/)
  })

  it.each(ENTRYWAY_REQUIRED_ENV)('names %s when it is missing', (name) => {
    const env = { ...VALID_ENTRYWAY_ENV, [name]: undefined }
    const run = () => {
      assertEntrywayEnv(env)
    }
    expect(run).toThrow(/EPDS_MODE=entryway/)
    expect(run).toThrow(new RegExp(`missing or empty: ${name}(?!_)`))
  })

  it.each(ENTRYWAY_REQUIRED_ENV)('treats an empty %s as missing', (name) => {
    expect(() => {
      assertEntrywayEnv({ ...VALID_ENTRYWAY_ENV, [name]: '' })
    }).toThrow(new RegExp(`missing or empty: ${name}(?!_)`))
  })

  it('treats a whitespace-only value as missing', () => {
    expect(() => {
      assertEntrywayEnv({ ...VALID_ENTRYWAY_ENV, PDS_ENTRYWAY_DID: '  ' })
    }).toThrow(/missing or empty: PDS_ENTRYWAY_DID/)
  })

  it('lists every missing variable in one error', () => {
    const run = () => {
      assertEntrywayEnv({ PDS_ENTRYWAY_URL: 'https://entryway.example' })
    }
    expect(run).toThrow(
      /missing or empty: PDS_ENTRYWAY_DID, PDS_ENTRYWAY_JWT_VERIFY_KEY_K256_PUBLIC_KEY_HEX, PDS_ENTRYWAY_PLC_ROTATION_KEY\)/,
    )
  })

  it('tells the operator what to do', () => {
    expect(() => {
      assertEntrywayEnv({})
    }).toThrow(/Entryway onboarding.*EPDS_MODE=epds/)
  })

  it('rejects a PDS_ENTRYWAY_URL that is not an http(s) URL', () => {
    for (const value of ['entryway.example', 'ftp://entryway.example']) {
      expect(() => {
        assertEntrywayEnv({ ...VALID_ENTRYWAY_ENV, PDS_ENTRYWAY_URL: value })
      }).toThrow(/PDS_ENTRYWAY_URL must be an http\(s\) URL/)
    }
  })

  it('rejects a PDS_ENTRYWAY_DID that is not a DID', () => {
    expect(() => {
      assertEntrywayEnv({
        ...VALID_ENTRYWAY_ENV,
        PDS_ENTRYWAY_DID: 'entryway.example',
      })
    }).toThrow(/PDS_ENTRYWAY_DID must be a DID/)
  })

  it('does not echo setting values in the error', () => {
    const message = messageOf(() => {
      assertEntrywayEnv({
        ...VALID_ENTRYWAY_ENV,
        PDS_ENTRYWAY_URL: 'not a url',
        PDS_ENTRYWAY_PLC_ROTATION_KEY: '',
      })
    })
    expect(message).toContain('PDS_ENTRYWAY_URL must be an http(s) URL')
    expect(message).not.toContain('not a url')
  })

  it('does not reject leftover ePDS settings', () => {
    expect(() => {
      assertEntrywayEnv({
        ...VALID_ENTRYWAY_ENV,
        AUTH_HOSTNAME: 'auth.pds.example',
        EPDS_CALLBACK_SECRET: 'secret',
        EPDS_INTERNAL_SECRET: 'internal',
        EPDS_INVITE_CODE: 'invite',
        PDS_OAUTH_TRUSTED_CLIENTS: 'https://app.example/client-metadata.json',
        PDS_SIGNUP_ALLOW_CONSENT_SKIP: 'true',
        PDS_PREVIEW_ROUTES: '1',
        EPDS_TEST_HOOKS: '1',
      })
    }).not.toThrow()
  })

  it('does not require ePDS settings', () => {
    // No AUTH_HOSTNAME, EPDS_CALLBACK_SECRET or EPDS_INTERNAL_SECRET:
    // the entryway mode must not demand auth-service configuration.
    expect(() => {
      assertEntrywayEnv({ ...VALID_ENTRYWAY_ENV })
    }).not.toThrow()
  })
})
