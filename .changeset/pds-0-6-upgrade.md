---
'ePDS': minor
---

Signing in and account creation now run on a newer release of the AT Protocol server software.

**Affects:** End users, Client app developers, Operators

**End users:** The permission list on the "Authorize" screen has a new look (icons in round badges). Sign-in works as before.

**Client app developers:** No client-side changes required. Trusted clients whose `branding.css` styles the consent screen's permission rows should re-check it against the new markup.

**Operators:**

- Upgraded packages: `@atproto/pds` 0.6.6, `@atproto/oauth-provider` 0.29.2, `@atproto/oauth-provider-ui` 0.11.6. No ePDS environment variables changed.
- On first start pds-core prepares every existing account for "spaces" in the background (on by default since `@atproto/pds` 0.5.69; ePDS does not use spaces, so leave the default). For each account it creates an encryption key (a new `kem_key` file under `/data/actors/`; each account's database also grows by about 96 KiB), publishes it to the account's DID document with one PLC operation signed by `PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX`, then emits one `#identity` event, so firehose consumers see one per account. Publishing starts after a random delay of up to 24 hours chosen on the first boot (`PDS_SPACES_MIGRATION_JITTER_WINDOW_MS`), then runs one account every 4.5 seconds (`PDS_SPACES_MIGRATION_PUBLISH_INTERVAL_MS`). Follow progress under `spacesMigration` in `/xrpc/_health`; the PDS's own logs for it appear only with `LOG_ENABLED=true`, so watch the health route, not the logs. An account whose DID lacks the PDS rotation key is recorded `unpublishable` and is not retried; re-queue it with `POST /xrpc/internal.pds.checkSpacesMigration` (admin credentials). Treat the publisher as a PLC writer when you follow `docs/plc-key-rotation.md`; `PDS_SPACES_MIGRATION=disabled` pauses it.
- The upgrade adds migrations to `account.sqlite` (009, 010) and to each account's own database. ePDS 0.12.0 (`@atproto/pds` 0.5.66) can still start on migrated data; anything older cannot, and published PLC changes are not undone. If accounts are deleted while rolled back, `/xrpc/internal.pds.recountSpacesMigration` corrects the health counters. Snapshot the whole data volume (`account.sqlite` with any `-wal`/`-shm` files, and `actors/`) before cutover, and size the volume for the growth above.
- The PDS now resolves OAuth client and DID-document hostnames with a DNS resolver that ignores `/etc/hosts`; set `PDS_USE_SYSTEM_DNS_LOOKUP=true` to go back.
