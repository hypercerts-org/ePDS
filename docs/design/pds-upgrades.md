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

## Upgrade procedure

1. Pick the target `@atproto/pds` release and note the exact `@atproto/oauth-provider` and `@atproto/oauth-provider-ui` versions it resolves. Update all three exact pins in `packages/pds-core/package.json` together; check `packages/shared` for `@atproto-labs/fetch-node`.
2. Compare upstream changes against [pds-white-boxing.md](pds-white-boxing.md) and inspect for new database migrations, lexicon changes, provider API removals, and behavior changes.
3. Regenerate `pnpm-lock.yaml` with `pnpm install` and confirm the graph resolves one aligned copy of PDS, OAuth provider, and provider UI.
4. Run the checks:

   ```bash
   pnpm format:check
   pnpm lint
   pnpm typecheck
   pnpm build
   pnpm test
   pnpm test:coverage
   ```

5. Run AiaB e2e before releasing. CI runs the default profile and the serial `@otp-expiry` profile; locally:

   ```bash
   EPDS_E2E_PROJECT=epds-e2e-local EPDS_E2E_PROFILE=default pnpm test:e2e:atmosphere
   ```

6. Update this file’s stack table and add a version note for the new release, plus the white-boxing “Last verified against” line.
7. Snapshot production data before deploying (see below). Deploy, confirm `/xrpc/_health`, health endpoints, and a real sign-in/OAuth/repo write, then keep the previous image and snapshot for rollback.

## Snapshot and rollback

Before an upgrade or any maintenance that can migrate data, take a consistent snapshot of the full data volume. Keep `kem_key` files in later backups.

- For SQLite, stop pds-core then copy `account.sqlite` with its `-wal` and `-shm` files, or take an online snapshot with `sqlite3 account.sqlite ".backup 'account.snapshot.sqlite'"` (or `VACUUM INTO`). A plain copy of a running database can be inconsistent.
- If startup fails before traffic or writes, preserve logs and the failed volume, then try the previous image against the same volume.
- If behavior is wrong after traffic starts, stop writers and preserve the upgraded volume before deciding how to reconcile writes.
- Restore a pre-upgrade snapshot only for confirmed data corruption or incompatible writes and only with explicit operator approval. Snapshot restoration discards post-snapshot writes.

Rollback caveats:

- The `008-account-email-auth-factor` migration added in 0.5.66 is one-way: a previous image refuses a database that has run it. Rolling back means restoring a pre-migration `account.sqlite` snapshot, losing writes made after that snapshot.
- 0.6.6’s background spaces migration writes to PLC; it adds roughly 96 KiB per account on scratch data. Rolling back does not undo PLC writes or firehose events. Restoring a pre-upgrade snapshot after publication can leave DID documents pointing at keys absent from the restored volume; this recovery path was not tested. If accounts were deleted during rollback, recount migration progress after rolling forward.
- Before rotating PLC keys, disable the spaces-migration publisher and coordinate with every PLC writer. See [PLC key rotation](../plc-key-rotation.md#when-deployments-recover-freeze-reconcile-and-cut-over).

## Version notes

### 0.6.6 → 0.7.1

PDS 0.7.1 ships bluesky-social/atproto#5831 and therefore needs no pnpm patch or extra Dockerfile handling.

- No new database migration or lexicon change was found between 0.6.6 and 0.7.1. Boot probes produced identical account, sequencer, and DID-cache schemas, `describeServer` output, and OAuth authorization-server metadata.
- `@atproto/oauth-provider` 0.30.0 removes unused constructor parameters and widens JWK types; ePDS’s white-boxed call sites are unchanged. Provider UI 0.11.7 changes translations only.
- Minor upstream behavior changes: `HEAD com.atproto.sync.getBlob` is answered from stored metadata for every blobstore; self-service account deletion is refused while the account is taken down; an empty-string `takedownRef` counts as a takedown; admin account views omit `invites` and `invitedBy` when `PDS_INVITE_REQUIRED=false`.
- The 0.6.6 snapshot guidance above still applies because 0.7.1 ships in the same unreleased line.
- With `PDS_ENTRYWAY_URL` set, the bundled PDS accepts an entryway `com.atproto.server.createAccount` call for an existing DID without a `plcOp` (the account starts deactivated with fresh keys), and `com.atproto.identity.getRecommendedDidCredentials` omits `rotationKeys` for non-did:plc accounts. Running the default ePDS auth integration behind an entryway remains unsupported.

### 0.5.66 → 0.6.6

Before running any 0.6.6 process, including `backfill:email-confirmed`, take a consistent snapshot of the full data volume (see above). PDS 0.5.66 started on data migrated by 0.6.6 in scratch testing; PDS 0.5.61 and earlier require a pre-upgrade snapshot.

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

## Validation checklist

- Aligned single copies of PDS, OAuth provider, and provider UI in the lockfile.
- `format:check`, `lint`, `typecheck`, `build`, `test`, `test:coverage`.
- New-user random-handle signup, existing-user login, handle recovery, first client grant, expanded-scope consent, trusted signup consent skip, PAR keepalive, device-session reuse, account selection, consent/chooser previews, token exchange and authenticated XRPC.
- Desktop and mobile rendering of custom email/OTP/handle pages and upstream consent/chooser pages, including CSP and client CSS ordering.
- Docker image Node/Undici versions, `better-sqlite3` loading, startup against copied existing data, `/health` and `/xrpc/_health`, repo/identity operations, blob uploads, and previous-image startup against upgraded data.
- AiaB default and `@otp-expiry` profiles.

## Known evidence limits

Previous upgrade assessments were source/static checks plus targeted scratch runs unless a version note says otherwise. Do not treat old screenshots, mocked tests, or host-only checks as runtime proof under a new dependency graph. Record exact image versions and AiaB results for each upgrade.
