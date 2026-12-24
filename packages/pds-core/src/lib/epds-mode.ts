/**
 * Runtime mode selection for the pds-core image.
 *
 * One image runs in two modes, chosen by `EPDS_MODE`:
 *
 *   - `epds` (default): the full ePDS integration — passwordless OAuth via
 *     auth-service, the `/oauth/epds-callback` endpoint, branding injection.
 *   - `entryway`: the stock upstream `@atproto/pds` running behind an
 *     Entryway. No ePDS auth integration is installed.
 *
 * Both helpers here are pure functions of an env object so they can be
 * tested without touching `process.env`.
 */
import { isValidDid } from '@atproto/syntax'

export const EPDS_MODES = ['epds', 'entryway'] as const
export type EpdsMode = (typeof EPDS_MODES)[number]

export const DEFAULT_EPDS_MODE: EpdsMode = 'epds'

/**
 * Settings upstream `@atproto/pds` needs to run behind an Entryway.
 *
 * Upstream only enters entryway mode when `PDS_ENTRYWAY_URL` is set; with it
 * unset the PDS quietly runs standalone. `EPDS_MODE=entryway` must never
 * degrade that way, so all four are checked here rather than left to
 * upstream's own assertion.
 */
export const ENTRYWAY_REQUIRED_ENV = [
  'PDS_ENTRYWAY_URL',
  'PDS_ENTRYWAY_DID',
  'PDS_ENTRYWAY_JWT_VERIFY_KEY_K256_PUBLIC_KEY_HEX',
  'PDS_ENTRYWAY_PLC_ROTATION_KEY',
] as const

/**
 * Resolve `EPDS_MODE`. Unset or blank means `epds`, so existing deployments
 * keep their behaviour. Anything else must match a mode exactly — a typo
 * such as `entrway` must not silently fall back to the full ePDS stack.
 */
export function resolveEpdsMode(
  env: NodeJS.ProcessEnv = process.env,
): EpdsMode {
  const raw = env.EPDS_MODE?.trim()
  if (!raw) return DEFAULT_EPDS_MODE
  const mode = EPDS_MODES.find((m) => m === raw)
  if (!mode) {
    const allowed = EPDS_MODES.map((m) => JSON.stringify(m)).join(', ')
    throw new Error(
      `Invalid EPDS_MODE ${JSON.stringify(raw)}. ` +
        `Allowed values: ${allowed}. ` +
        `Set EPDS_MODE to one of these, or unset it to use the default (${JSON.stringify(DEFAULT_EPDS_MODE)}).`,
    )
  }
  return mode
}

function isHttpUrl(value: string): boolean {
  try {
    const { protocol } = new URL(value)
    return protocol === 'http:' || protocol === 'https:'
  } catch {
    return false
  }
}

function isOriginOnly(value: string): boolean {
  try {
    return value === new URL(value).origin
  } catch {
    return false
  }
}

/**
 * Check the settings `EPDS_MODE=entryway` needs, and throw one error naming
 * every problem so the operator can fix them in a single pass.
 *
 * Only the four `PDS_ENTRYWAY_*` settings are checked. Variables that belong
 * to the ePDS mode (`AUTH_HOSTNAME`, `EPDS_CALLBACK_SECRET`, …) are
 * deliberately not inspected: operators keep them in place so they can switch
 * back, and this function must not turn them into startup failures.
 * Values are not echoed in errors; the key settings are credentials.
 */
export function assertEntrywayEnv(env: NodeJS.ProcessEnv = process.env): void {
  const missing = ENTRYWAY_REQUIRED_ENV.filter((name) => !env[name]?.trim())

  const invalid: string[] = []
  // Compare the raw value, not the trimmed copy: upstream reads the
  // environment again and echoes the value verbatim, so whitespace we trim
  // away during validation would still reach OAuth metadata and DID parsing.
  const rawUrl = env.PDS_ENTRYWAY_URL ?? ''
  const url = rawUrl.trim()
  if (url && rawUrl !== url) {
    invalid.push(
      'PDS_ENTRYWAY_URL must not have leading or trailing whitespace',
    )
  } else if (url && !isHttpUrl(url)) {
    invalid.push('PDS_ENTRYWAY_URL must be an http(s) URL')
  } else if (url && !isOriginOnly(url)) {
    invalid.push(
      'PDS_ENTRYWAY_URL must be the Entryway origin with no trailing slash or path (e.g. https://entryway.example)',
    )
  }
  const rawDid = env.PDS_ENTRYWAY_DID ?? ''
  const did = rawDid.trim()
  if (did && rawDid !== did) {
    invalid.push(
      'PDS_ENTRYWAY_DID must not have leading or trailing whitespace',
    )
  } else if (did && !isValidDid(did)) {
    invalid.push(
      'PDS_ENTRYWAY_DID must be a DID such as did:web:entryway.example',
    )
  }

  if (missing.length === 0 && invalid.length === 0) return

  const problems: string[] = []
  if (missing.length > 0) {
    problems.push(`missing or empty: ${missing.join(', ')}`)
  }
  problems.push(...invalid)
  throw new Error(
    `EPDS_MODE=entryway is set but the Entryway settings are not usable (${problems.join('; ')}). ` +
      `Set all of ${ENTRYWAY_REQUIRED_ENV.join(', ')} to the values from your Entryway onboarding, ` +
      `or set EPDS_MODE=epds (or unset it) and unset PDS_ENTRYWAY_URL to run the standalone ePDS. ` +
      `Refusing to start: without them the PDS would run standalone instead of behind the Entryway.`,
  )
}
