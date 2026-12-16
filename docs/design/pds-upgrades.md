# PDS upgrades

Operational guide for upgrading `@atproto/pds` in ePDS. Upstream internals that
ePDS relies on are catalogued in [pds-white-boxing.md](pds-white-boxing.md);
check that list on every bump.

## Current stack

Keep these exact pins aligned in `packages/pds-core/package.json`:

| Package                      | Current pin | Notes                                                                                   |
| ---------------------------- | ----------- | --------------------------------------------------------------------------------------- |
| `@atproto/pds`               | 0.7.1       | Bundled PDS                                                                             |
| `@atproto/oauth-provider`    | 0.30.0      | Must match the provider resolved by `@atproto/pds`; mixed copies fail typechecking      |
| `@atproto/oauth-provider-ui` | 0.11.7      | Must match the provider UI resolved by `@atproto/pds`                                   |
| `@atproto-labs/fetch-node`   | 0.5.0       | Direct pin in `packages/shared`; update independently when upstream changes its version |

Node engine range: `^22.22.3 || ^24.11.1 || >=25.1.0` (matching `@atproto/pds`).

## Version notes

### 0.6.6 → 0.7.1

PDS 0.7.1 ships bluesky-social/atproto#5831 and therefore needs no pnpm patch or extra Dockerfile handling.

- No new database migration or lexicon change was found between 0.6.6 and 0.7.1. Boot probes produced identical account, sequencer, and DID-cache schemas, `describeServer` output, and OAuth authorization-server metadata.
- `@atproto/oauth-provider` 0.30.0 removes unused constructor parameters and widens JWK types; ePDS’s white-boxed call sites are unchanged. Provider UI 0.11.7 changes translations only.
- Minor upstream behavior changes: `HEAD com.atproto.sync.getBlob` is answered from stored metadata for every blobstore; self-service account deletion is refused while the account is taken down; an empty-string `takedownRef` counts as a takedown; admin account views omit `invites` and `invitedBy` when `PDS_INVITE_REQUIRED=false`.
- The 0.6.6 snapshot guidance above still applies because 0.7.1 ships in the same unreleased line.
- With `PDS_ENTRYWAY_URL` set, the bundled PDS accepts an entryway `com.atproto.server.createAccount` call for an existing DID without a `plcOp` (the account starts deactivated with fresh keys), and `com.atproto.identity.getRecommendedDidCredentials` omits `rotationKeys` for non-did:plc accounts. Running the default ePDS auth integration behind an entryway remains unsupported.

### 0.5.66 → 0.6.6

Before running any 0.6.6 process, including `backfill:email-confirmed`, take a consistent snapshot of the full data volume. PDS 0.5.66 started on data migrated by 0.6.6 in scratch testing; PDS 0.5.61 and earlier require a pre-upgrade snapshot.

Browser sign-in passed for an untrusted loopback client against mock PLC. Trusted-client branding, session reuse, and production-scale migration were not verified in that run.

### 0.5.34 → 0.5.66

ePDS moved to `@atproto/pds` 0.5.66 with `@atproto/oauth-provider` 0.27.3,
`@atproto/oauth-provider-ui` 0.11.2 and `@atproto-labs/fetch-node` 0.5.0 in
`packages/shared`. Each resolves to a single copy in the lockfile.

| Change upstream                                                 | ePDS handling                                                                       |
| --------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `createAccount()` returns `{ account, remembered }`             | Destructure `account` at both call sites                                            |
| `getAccount()` may return `null`                                | Treated as account-resolution failure (existing 500 guard)                          |
| `email` typed `${string}@${string}`                             | `isEmailAddress()` guard in `lib/identifier-guards.ts`; callback returns 400 if bad |
| `upsertDeviceAccount()` is `protected`                          | Bracket access in `lib/device-binding.ts` (returning users need it)                 |
| `requestManager.setAuthorized()` returns `{ code, parameters }` | Consent-skip moved to `lib/consent-skip.ts`, typed so tsc checks the shape          |
| `/oauth/authorize` accepts only PAR `request_uri`               | Clients using `@atproto/oauth-client-node` already use PAR                          |
| `/oauth/authorize` now allows `sec-fetch-site: same-site`       | ePDS rewrite is a no-op                                                             |
| `@atproto/pds` engines `^22.22.3 \|\| ^24.11.1 \|\| >=25.1.0`   | Same range in root and `pds-core` engines; `.nvmrc` 22.22.3                         |

`safeFetchWrap` in `@atproto-labs/fetch-node` 0.5.0 keeps the same options
(`timeout`, `responseMaxSize`, `allowHttp`, `allowPrivateIps`,
`allowImplicitRedirect`) used by `packages/shared/src/safe-fetch.ts`. The
returned fetch is `AsyncDisposable`; ePDS keeps one long-lived instance and does
not dispose it.

PDS 0.5.66 adds the one-way `008-account-email-auth-factor` migration to
`account.sqlite`. The previous image refuses a database that has run it; rather
than rolling back in place, restore a pre-cutover snapshot. Full AiaB e2e
(including trusted-client consent skip and chooser scenarios), Google sign-in,
and real-browser chooser DOM behavior were not verified for that hop.
