---
'ePDS': minor
---

The permission list has a new look when you approve an app.

**Affects:** End users, Client app developers, Operators

**End users:** Sign-in works as before; you don’t need to do anything differently.

**Client app developers:** If your trusted client's `branding.css` styles permission rows, re-check the consent screen.

**Operators:** Before upgrading to `@atproto/pds` 0.7.1, snapshot the full data volume and budget about 96 KiB per account. ePDS 0.12.0 was tested on migrated data. Rollback does not undo PLC writes. Restoring a pre-upgrade snapshot after publication can leave DID documents pointing to missing keys; see the [rollback notes](https://github.com/hypercerts-org/ePDS/blob/main/docs/design/pds-0.5.34-upgrade.md#follow-up-upgrade-to-atprotopds-066) for this untested recovery path.

- The background spaces migration writes to PLC. Track `spacesMigration` in `/xrpc/_health` and [pause it before rotating PLC keys](https://github.com/hypercerts-org/ePDS/blob/main/docs/plc-key-rotation.md#when-deployments-recover-freeze-reconcile-and-cut-over).
- If your PDS relies on `/etc/hosts` or DNS search domains for OAuth client or DID-document lookups, set `PDS_USE_SYSTEM_DNS_LOOKUP=true`.
- With `PDS_ENTRYWAY_URL` set, the bundled PDS now accepts an entryway `com.atproto.server.createAccount` call for an existing DID without a `plcOp` (the account starts deactivated with fresh keys). `com.atproto.identity.getRecommendedDidCredentials` omits `rotationKeys` for non-did:plc accounts. The default ePDS auth integration is still unsupported behind an entryway; set `EPDS_MODE=entryway` to run the stock PDS instead.
