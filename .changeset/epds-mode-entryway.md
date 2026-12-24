---
'ePDS': minor
---

New `EPDS_MODE` setting lets the pds-core image run as a stock PDS behind an Entryway.

**Affects:** Operators

**Operators:** Set `EPDS_MODE` to `epds` (the default when unset or empty, same behaviour as before) or `entryway`. Any other value stops startup with an error naming the allowed values.

- With `EPDS_MODE=entryway`, pds-core runs the stock `@atproto/pds` with no ePDS sign-in integration, and auth-service is not used. `/health` and `/tls-check` respond as before, so healthchecks and Caddy need no change.
- Entryway mode requires `PDS_ENTRYWAY_URL`, `PDS_ENTRYWAY_DID`, `PDS_ENTRYWAY_JWT_VERIFY_KEY_K256_PUBLIC_KEY_HEX` and `PDS_ENTRYWAY_PLC_ROTATION_KEY`. Startup fails and lists any that are missing or empty, so it never starts as a standalone PDS. `PDS_ENTRYWAY_URL` must be the Entryway origin with no trailing slash, path, or surrounding whitespace (e.g. `https://entryway.example`), and `PDS_ENTRYWAY_DID` must not have surrounding whitespace; upstream reads the raw values verbatim, so pds-core rejects them at startup instead of letting Entryway fail later with `metadata-mismatch`.
- `PDS_ENTRYWAY_ADMIN_TOKEN` is optional and takes the `inboundToken` from Entryway onboarding. Upstream `@atproto/pds` 0.7.1 reads it and constructs `entrywayAdminClient` from it, but does not currently invoke that client; when unset, it falls back to `PDS_ADMIN_PASSWORD`. In Docker Compose the top-level `.env` is shared with auth-service and Caddy, so supply the token through pds-core's own service environment (or rotate it if it was already in the shared file) to keep it scoped to pds-core.
- Your existing ePDS settings (`AUTH_HOSTNAME`, `EPDS_CALLBACK_SECRET`, `EPDS_INTERNAL_SECRET` and the rest) can stay set. They are ignored in entryway mode. To return to standalone ePDS, unset `EPDS_MODE` and `PDS_ENTRYWAY_URL`: upstream `@atproto/pds` enters Entryway mode whenever `PDS_ENTRYWAY_URL` is set, so pds-core refuses to start in `epds` mode while it is still set. Let in-flight sign-ins finish before switching; the switch removes the ePDS callback they return to.
- The flag does not onboard the PDS to the Entryway, import accounts, or move PLC authority. Do that separately before switching.
