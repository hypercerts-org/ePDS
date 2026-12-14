---
'ePDS': patch
---

The bundled PDS software now includes an upstream change for moving accounts in through an entryway.

**Affects:** Operators

**Operators:** The change is [atproto#5831](https://github.com/bluesky-social/atproto/pull/5831), applied to `@atproto/pds` 0.6.6 as a pnpm patch. Running pds-core with `PDS_ENTRYWAY_URL` set is not supported yet: the OAuth metadata and callback routes return 500.

- With `PDS_ENTRYWAY_URL` set, the entryway can call `com.atproto.server.createAccount` with an existing DID, its service JWT and no `plcOp`. The account is created deactivated, with no email or password.
- The `com.atproto.identity.getRecommendedDidCredentials` route no longer returns `rotationKeys` for non-did:plc accounts. This applies with or without an entryway.
- Custom Dockerfiles must `COPY patches/` before `pnpm install --frozen-lockfile`.
