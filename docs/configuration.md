# Configuration

Each package has its own `.env.example` documenting the variables it reads:

- [`packages/pds-core/.env.example`](../packages/pds-core/.env.example)
- [`packages/auth-service/.env.example`](../packages/auth-service/.env.example)
- [`packages/demo/.env.example`](../packages/demo/.env.example)

Run `./scripts/setup.sh` to create and populate all `.env` files and
auto-generate secrets. Safe to re-run — existing secrets are preserved.

## Deployment contexts

| Context             | How vars are loaded                                                                                                        |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| **docker-compose**  | core, auth, and caddy load the top-level `.env` via `env_file`. demo loads `packages/demo/.env`.                           |
| **Railway**         | Each service reads only its own per-package `.env`. Run `setup.sh` locally, then paste into each service's raw env editor. |
| **`pnpm dev`**      | `dotenv.config()` in pds-core loads the top-level `.env`. Auth-service inherits the same process environment.              |
| **`pnpm dev:demo`** | Next.js loads `packages/demo/.env` automatically.                                                                          |

## Shared variables

> Set these on **both** pds-core and auth-service. In Docker Compose they come from the single top-level `.env`; on Railway, use a shared variable group or paste identical values into both services.

These must have **identical values** in pds-core and auth-service. They are
marked `[shared]` in the per-package `.env.example` files.

| Variable                   | Description                                                                                                                                                                                                                                                                 |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EPDS_VERSION`             | Override the version string returned by `/health`. In Docker/Railway builds this is set automatically to `<package.json version>+<8-char commit SHA>`. In dev it falls back to the root `package.json` version. Only set this if you need a custom override.                |
| `PDS_HOSTNAME`             | Your PDS domain — handles will be `<random>.PDS_HOSTNAME`                                                                                                                                                                                                                   |
| `PDS_PUBLIC_URL`           | Public URL of the PDS (e.g. `https://pds.example.com`). The PDS derives its advertised OAuth `issuer` from it; the Atmosphere hand-off sends that issuer as `iss`                                                                                                           |
| `EPDS_CALLBACK_SECRET`     | **Required.** HMAC-SHA256 secret signing the `/oauth/epds-callback` redirect — generate with `openssl rand -hex 32`. Both pds-core and auth-service refuse to start if unset.                                                                                               |
| `EPDS_INTERNAL_SECRET`     | Shared secret for internal service-to-service calls (auth → PDS) — generate with `openssl rand -hex 32`                                                                                                                                                                     |
| `PDS_ADMIN_PASSWORD`       | PDS admin API password (auth-service uses it for account provisioning)                                                                                                                                                                                                      |
| `NODE_ENV`                 | Set to `development` for dev mode (disables secure cookies)                                                                                                                                                                                                                 |
| `LOG_LEVEL`                | Log verbosity: `fatal`, `error`, `warn`, `info` (default), `debug`, or `trace`. Applied to both pds-core and auth-service.                                                                                                                                                  |
| `PDS_TERMS_OF_SERVICE_URL` | Public URL of your terms of service. Read by upstream PDS for its own surfaces and by auth-service for the login-page footer line. Both this and `PDS_PRIVACY_POLICY_URL` must be set for the login-page line to render; if either is missing the line is omitted entirely. |
| `PDS_PRIVACY_POLICY_URL`   | Public URL of your privacy policy. See `PDS_TERMS_OF_SERVICE_URL` above for the join condition.                                                                                                                                                                             |

## PDS Core

> All variables in this section are set on the **pds-core** service only (except shared variables listed above).

| Variable                                    | Description                                                                                                                                           |
| ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EPDS_MODE`                                 | Runtime mode: `epds` (default) or `entryway`. See [Runtime mode](#runtime-mode-epds_mode).                                                            |
| `PDS_PORT`                                  | Port for PDS Core. Resolved as `PDS_PORT` → `PORT` → `3000`, so platforms that inject `PORT` (e.g. Railway) work without a service-specific override. |
| `PDS_DATA_DIRECTORY`                        | Path to data directory (default `/data`)                                                                                                              |
| `PDS_DID_PLC_URL`                           | AT Protocol PLC directory URL (default `https://plc.directory`)                                                                                       |
| `PDS_BSKY_APP_VIEW_URL`                     | Bluesky app view URL (default `https://api.bsky.app`)                                                                                                 |
| `PDS_BSKY_APP_VIEW_DID`                     | Bluesky app view DID (default `did:web:api.bsky.app`)                                                                                                 |
| `PDS_CRAWLERS`                              | AT Protocol crawlers (default `https://bsky.network`)                                                                                                 |
| `PDS_JWT_SECRET`                            | Secret for JWT signing — generate with `openssl rand -hex 32`                                                                                         |
| `PDS_DPOP_SECRET`                           | Secret for DPoP — generate with `openssl rand -hex 32`                                                                                                |
| `PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX` | secp256k1 private key for PLC rotation — see [deployment.md](deployment.md)                                                                           |
| `PDS_EMAIL_SMTP_URL`                        | SMTP URL (e.g. `smtps://user:pass@smtp.resend.com:465`)                                                                                               |
| `PDS_EMAIL_FROM_ADDRESS`                    | Sender address for PDS emails                                                                                                                         |
| `PDS_BLOBSTORE_DISK_LOCATION`               | Path to blob storage directory (default `/data/blobs`)                                                                                                |
| `EPDS_INVITE_CODE`                          | Pre-generated invite code for account creation (see [deployment.md](deployment.md#invite-codes))                                                      |
| `PDS_INVITE_REQUIRED`                       | Whether invite codes are required for account creation (default `true`)                                                                               |

### Runtime mode (`EPDS_MODE`)

The pds-core image runs in one of two modes, chosen by `EPDS_MODE`:

| Value            | What runs                                                                                                                                                                                                                |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `epds` (default) | The full ePDS integration: passwordless sign-in through auth-service, `/oauth/epds-callback`, branding and the other ePDS features described in this document. Unset or empty means `epds`.                              |
| `entryway`       | The stock upstream `@atproto/pds` running behind an Entryway. None of the ePDS auth integration is installed, and [auth-service](../packages/auth-service/.env.example) is not used. Sign-in is handled by the Entryway. |

Any other value stops startup with an error naming `EPDS_MODE` and the allowed values. Values are case-sensitive.

In `entryway` mode all four of these are required. Startup fails and lists any that are missing or empty, so the process cannot quietly start as a standalone PDS:

| Variable                                          | Description                                                                                                 |
| ------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `PDS_ENTRYWAY_URL`                                | Origin of the Entryway, e.g. `https://entryway.example` (no trailing slash or path). Also the OAuth issuer. |
| `PDS_ENTRYWAY_DID`                                | DID of the Entryway, e.g. `did:web:entryway.example`.                                                       |
| `PDS_ENTRYWAY_JWT_VERIFY_KEY_K256_PUBLIC_KEY_HEX` | Entryway's secp256k1 public key (hex) for verifying its JWTs.                                               |
| `PDS_ENTRYWAY_PLC_ROTATION_KEY`                   | The Entryway's PLC rotation key, as given in your Entryway onboarding.                                      |

Optional Entryway setting:

| Variable                   | Description                                                                                                                                                                                                                                                                                                                        |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PDS_ENTRYWAY_ADMIN_TOKEN` | The 32-byte base64url `inboundToken` generated by Entryway's PDS onboarding UI. Upstream `@atproto/pds` 0.7.1 reads it and constructs `entrywayAdminClient` from it, but does not currently invoke that client; when unset, upstream falls back to `PDS_ADMIN_PASSWORD`. Set it so the fallback does not reuse the admin password. |

In Docker Compose, the top-level `.env` is injected into `core`, `auth` and `caddy`, so a value placed there reaches all three containers. Keep `PDS_ENTRYWAY_ADMIN_TOKEN` scoped to pds-core by supplying it through pds-core's own service environment (a Compose override for `core`, or the `pds-core` service on Railway) rather than the shared `.env`, and rotate it if it was already placed in a shared environment file.

Use the values from your Entryway onboarding. `PDS_ENTRYWAY_URL` is echoed verbatim by upstream as the OAuth issuer and into `/.well-known/oauth-protected-resource`, while Entryway expects an exact `https:` origin with no trailing slash. pds-core rejects a trailing slash, path, query, fragment, credentials or leading/trailing whitespace at startup instead of letting Entryway fail later with `metadata-mismatch`. It also rejects leading/trailing whitespace in `PDS_ENTRYWAY_DID`, because upstream reads the raw environment value rather than a trimmed copy. Everything else this PDS needs (`PDS_HOSTNAME`, `PDS_JWT_SECRET`, `PDS_ADMIN_PASSWORD`, and so on) is still validated by upstream `@atproto/pds`, as in `epds` mode.

Things to know when using `entryway`:

- Your existing ePDS settings can stay in place and are ignored, so switching back needs no cleanup there. This covers `AUTH_HOSTNAME`, `EPDS_CALLBACK_SECRET`, `EPDS_INTERNAL_SECRET`, `PDS_OAUTH_TRUSTED_CLIENTS`, `PDS_SIGNUP_ALLOW_CONSENT_SKIP`, `PDS_PREVIEW_ROUTES` and `EPDS_TEST_HOOKS`. They are not required and do not cause errors.
- To return to standalone ePDS, unset `EPDS_MODE` **and** `PDS_ENTRYWAY_URL`. Upstream `@atproto/pds` enters Entryway mode whenever `PDS_ENTRYWAY_URL` is set, so pds-core refuses to start in `epds` mode while `PDS_ENTRYWAY_URL` is still set and names the variable in the error. The other three required `PDS_ENTRYWAY_*` settings can stay.
- Quiesce in-flight sign-ins before switching to `entryway`. The switch removes `/oauth/epds-callback` and the `/_internal/*` routes, so a flow auth-service has already accepted but not yet handed back to the PDS fails and the user has to start a fresh sign-in. `/health` stays green throughout and does not show in-flight flows.
- `/health` and `/tls-check` keep working with the same responses, so healthchecks and Caddy's on-demand TLS policy need no change. `/tls-check` still approves `AUTH_HOSTNAME` (default `auth.localhost`) for certificate issuance, as before; it makes no request to it.
- If `PDS_RATE_LIMITS_ENABLED=true`, add Entryway's egress IP(s) to `PDS_RATE_LIMIT_BYPASS_IPS`. Entryway's existing-stock account import reads `getSubjectStatus` per account in addition to batched `getAccountInfos`, and those admin calls come from Entryway's egress addresses.
- On Railway, Entryway requires HTTPS on both `publicUrl` and `internalUrl`, while Railway's `*.railway.internal` addresses are plain HTTP. Register `internalUrl` equal to `publicUrl` (both HTTPS) and allowlist the PDS edge IP in Entryway's `PDS_REGISTRY_TARGETS`.
- In Docker Compose, `docker-compose.yml` still gates `caddy` on `auth: condition: service_healthy` and the `Caddyfile` still proxies `AUTH_HOSTNAME` to `auth:3001`. Retiring `auth-service` after switching to `entryway` requires updating `docker-compose.yml` and `Caddyfile` separately.
- OAuth discovery and sign-in are exactly what upstream serves. ePDS does not rewrite the authorization endpoint or add redirects, cookies, branding or `/_internal/*` routes.
- The flag only changes how pds-core starts. It does not import accounts, move PLC authority, or register this PDS with the Entryway. Onboard and associate the PDS with the Entryway separately before switching.

### Spaces migration (background PLC writer)

Leave the defaults on dev and production. The job updates each existing account's database, creates a `kem_key` file beside it, publishes the key to the DID document using the PDS rotation key, and emits one `#identity` event. New accounts publish the key when their DID is created.

| Variable                                   | Behavior                                                                                                                                                                                              |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PDS_SPACES_MIGRATION`                     | `enabled` (default) runs the job. `disabled` stops publishing; account databases migrate on access. Use `complete` only after every account is published: activation can then require a matching key. |
| `PDS_SPACES_MIGRATION_JITTER_WINDOW_MS`    | Maximum random delay before publishing starts (default 24 h). The start time is chosen on first boot and survives restarts.                                                                           |
| `PDS_SPACES_MIGRATION_PUBLISH_INTERVAL_MS` | Delay between publications (default 4500 ms).                                                                                                                                                         |
| `PDS_SPACES_MIGRATION_SWEEP_INTERVAL_MS`   | Delay between local account preparations (default 25 ms).                                                                                                                                             |

A Spaces OAuth grant can prioritize an account. Priority publications bypass both the initial delay and the interval, so these settings do not cap PLC traffic.

Monitor `spacesMigration` in `GET /xrpc/_health`. The PDS logs this job only with `LOG_ENABLED=true`. Accounts marked `unpublishable` are not retried automatically. After fixing the cause, re-queue the DID with `POST /xrpc/internal.pds.checkSpacesMigration` with PDS admin credentials, `Content-Type: application/json`, and a body like `{"did":"did:plc:..."}` (use the account’s DID). If counters drift, use `/xrpc/internal.pds.recountSpacesMigration` (`{"fix": true}` to apply corrections).

See the [PLC key rotation procedure](plc-key-rotation.md).

### DNS resolution for user-supplied URLs

Set `PDS_USE_SYSTEM_DNS_LOOKUP=true` to use system DNS lookup for user-supplied URLs, including OAuth client metadata and DID document service URLs. The default resolver does not read `/etc/hosts` or apply search domains.

### Trusted clients and consent skip

| Variable                        | Description                                                                                                                                                                                                                                                                                  |
| ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PDS_OAUTH_TRUSTED_CLIENTS`     | Comma-separated list of OAuth `client_id` URLs. Trusted clients get relaxed consent handling and [branding injection](#branding-injection-css-and-favicon) (CSS + favicon). Untrusted loopback clients prompt for consent on every login.                                                    |
| `PDS_SIGNUP_ALLOW_CONSENT_SKIP` | When `true` (or `1`), trusted clients whose metadata includes `"epds_skip_consent_on_signup": true` can skip the consent screen on initial sign-up. All three conditions must be met: this env var is truthy, the client is in `PDS_OAUTH_TRUSTED_CLIENTS`, and the client metadata opts in. |

For a trusted loopback client, the provider can skip the consent screen when
`login_hint` matches a single active session, the user has already granted
the requested scopes, and the client omits `prompt`.

### Branding injection (CSS and favicon)

Trusted clients (listed in `PDS_OAUTH_TRUSTED_CLIENTS`) can provide
custom CSS and one or two custom favicons in their `client-metadata.json`
under `branding.css`, `branding.favicon_url`, and (optionally)
`branding.favicon_url_dark`. When present, ePDS:

- Injects the CSS as a `<style>` tag into the auth-service login,
  OTP, choose-handle, and recovery pages, plus the PDS stock consent
  page (`/oauth/authorize`).
- Replaces the default ePDS `<link rel="icon">` tags on the
  auth-service login, choose-handle, and recovery pages with the
  client-supplied favicon(s). When both `favicon_url` and
  `favicon_url_dark` are set, two `<link>` tags are emitted gated by
  `prefers-color-scheme` so browsers automatically pick the variant
  matching the user's OS theme. When only `favicon_url` is set, a
  single bare `<link>` is emitted and the browser uses it for both
  schemes.

The CSS is size-capped at 32 KB and sanitised to prevent `</style>`
tag closure; the CSP `style-src` directive is updated with a SHA-256
hash of the injected CSS.

The favicon URLs must each be absolute HTTPS, at most 2048 chars
post-URL-normalisation, no userinfo credentials, and **same-origin
as the `client_id`** — the auth-service Content-Security-Policy
only widens `img-src` to the `client_id` origin, so a cross-origin
favicon would be silently blocked by the browser. URLs failing
validation are dropped with a warning logged, and the page falls
back to the default ePDS favicon.

Untrusted clients never get either form of injection regardless of
what their metadata contains.

Client-app developers can iterate on their `branding.css` (and on
`branding.favicon_url`) without walking through a real OAuth flow
each time by setting `AUTH_PREVIEW_ROUTES=1` on the auth-service
(covers login / OTP / choose-handle / recovery) and
`PDS_PREVIEW_ROUTES=1` on pds-core (covers the consent page). See
the
["Iterating on `branding.css`" section of the client tutorial](./tutorial.md#iterating-on-brandingcss)
for the list of preview routes and example URLs. Intended for preview
envs and dev instances only, not production.

Optional PDS email variables:

| Variable                        | Description                                      |
| ------------------------------- | ------------------------------------------------ |
| `PDS_CONTACT_EMAIL_ADDRESS`     | Contact address shown in PDS well-known metadata |
| `PDS_MODERATION_EMAIL_SMTP_URL` | Separate SMTP for moderation reports             |
| `PDS_MODERATION_EMAIL_ADDRESS`  | Moderation report address                        |

## Auth Service

> All variables in this section are set on the **auth-service** only.

| Variable              | Description                                                                                                                                                                                                 |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AUTH_HOSTNAME`       | Auth subdomain (e.g. `auth.pds.example.com`) — must be a subdomain of `PDS_HOSTNAME`                                                                                                                        |
| `AUTH_PORT`           | Port for Auth Service. Resolved as `AUTH_PORT` → `PORT` → `3001`, so platforms that inject `PORT` (e.g. Railway) work without a service-specific override.                                                  |
| `AUTH_SESSION_SECRET` | **Required.** Session secret — generate with `openssl rand -hex 32`. Auth service refuses to start if unset.                                                                                                |
| `PDS_INTERNAL_URL`    | **Required.** Internal URL for auth→PDS calls. Docker: `http://core:3000`; Railway: `http://<service>.railway.internal:3000`; local dev: `http://localhost:3000`. Auth service crashes at startup if unset. |

### Verification link settings

| Variable                   | Description                                                |
| -------------------------- | ---------------------------------------------------------- |
| `EPDS_LINK_EXPIRY_MINUTES` | Link expiry in minutes (default `10`)                      |
| `EPDS_LINK_BASE_URL`       | Base URL for verification links — must match AUTH_HOSTNAME |

### Legal links

The login page renders a "By signing in, you agree to …" line below the
card when both `PDS_TERMS_OF_SERVICE_URL` and `PDS_PRIVACY_POLICY_URL`
(see [Shared variables](#shared-variables)) are set. The optional
`PDS_LEGAL_ENTITY_NAME` controls the possessive in that line:

| Variable                | Description                                                                                                                                                                                                                                                                         |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PDS_LEGAL_ENTITY_NAME` | Optional. When set, the login-page terms line reads "By signing in, you agree to **\<name\>'s** Terms of Use and Privacy Policy." When unset, falls back to "By signing in, you agree to **the** Terms of Use and Privacy Policy." Auth-service only — pds-core does not read this. |

### OTP code

| Variable      | Description                                                                                                                                                                                           |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `OTP_LENGTH`  | Number of characters in the email verification code. Integer in the range 4–12 (default `8`). Values outside the range cause the auth service to fail on startup.                                     |
| `OTP_CHARSET` | Character set for the verification code: `numeric` (digits only, default) or `alphanumeric` (uppercase A–Z plus 0–9). Alphanumeric codes have higher entropy but lose the numeric on-screen keyboard. |

### Handle picker

| Variable                   | Description                                                                                                                                                                                                                                                                                                                    |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `EPDS_DEFAULT_HANDLE_MODE` | Default handle assignment mode for new user signups when neither the OAuth `epds_handle_mode` query parameter nor the client metadata field is set. One of `picker`, `random`, or `picker-with-random` (default: `picker-with-random`). See [tutorial.md](tutorial.md) for the full precedence rules and per-client overrides. |

### Better Auth session

| Variable             | Description                                             |
| -------------------- | ------------------------------------------------------- |
| `SESSION_EXPIRES_IN` | Session lifetime in seconds (default `604800` = 7 days) |
| `SESSION_UPDATE_AGE` | Session update age in seconds (default `86400` = 1 day) |

### Social providers (optional)

Google is the only social provider. Both ID and SECRET must be set to
enable it. Its button appears on the login page only for OAuth clients
that also list it in their client metadata
(`"epds_social_providers": ["google"]`), so enabling Google does not change
the login page of clients that did not ask for it.

| Variable               | Description                                                                        |
| ---------------------- | ---------------------------------------------------------------------------------- |
| `GOOGLE_CLIENT_ID`     | Google OAuth client ID — [Google Cloud Console](https://console.cloud.google.com/) |
| `GOOGLE_CLIENT_SECRET` | Google OAuth client secret                                                         |

#### Redirect URIs

better-auth handles the provider callback under `/api/auth` on the auth
service, so register exactly these URIs with the provider (one per auth
hostname, e.g. one for each environment):

| Provider | Redirect / callback URI                            |
| -------- | -------------------------------------------------- |
| Google   | `https://<AUTH_HOSTNAME>/api/auth/callback/google` |

#### Google setup

1. In the Google Cloud Console, create an OAuth client of type **Web
   application** and add the Google redirect URI above as an authorised
   redirect URI.
2. On the OAuth consent screen (in the current console: Google Auth
   Platform → Branding, Audience and Data Access), request only the
   `openid`, `email` and `profile` scopes; ePDS asks for nothing else.
3. Set the publishing status to **In production**. While it is
   **Testing**, only the test users listed on the consent screen (at
   most 100) can sign in.
4. Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` on the auth service
   and restart it.

#### Which social sign-ins are trusted

The email address is the only link between a social sign-in and a PDS
account, so ePDS accepts a social sign-in only when the provider proves
control of the address:

- **Google:** the ID token's `email_verified` must be `true` (a boolean,
  or the exact string `"true"`), and Google must be authoritative for the
  address: a `@gmail.com` / `@googlemail.com` address, or an address in a
  Google Workspace organisation's hosted domain (the token's `hd` claim
  equals the address's domain, ignoring case). An address in a Workspace
  secondary domain, or any `hd` that differs from the address's domain,
  does not count. For any other address Google only checked it once, when
  the Google account was created, so ePDS treats it as unverified
  ([Google's guidance](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)).

An unverified address never creates a user, a PDS account, or a session
ePDS honours: the user is returned to the login page with a message asking
them to sign in with an email code instead. A cancel at the provider also
returns to the login page.

### Email

| Variable                         | Description                                                                                                                                                                                                            |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EMAIL_PROVIDER`                 | Provider: `smtp`, `sendgrid`, `ses`, or `postmark` (default `smtp`)                                                                                                                                                    |
| `SMTP_HOST`                      | SMTP hostname (e.g. `smtp.resend.com`)                                                                                                                                                                                 |
| `SMTP_PORT`                      | SMTP port (e.g. `465`)                                                                                                                                                                                                 |
| `SMTP_USER`                      | SMTP username                                                                                                                                                                                                          |
| `SMTP_PASS`                      | SMTP password / API key                                                                                                                                                                                                |
| `SMTP_FROM`                      | Sender address — must be on a verified domain                                                                                                                                                                          |
| `SMTP_FROM_NAME`                 | Sender display name                                                                                                                                                                                                    |
| `SENDGRID_API_KEY`               | SendGrid API key (for `EMAIL_PROVIDER=sendgrid`)                                                                                                                                                                       |
| `AWS_REGION`                     | AWS region for SES (default `us-east-1`)                                                                                                                                                                               |
| `AWS_SES_SMTP_USER`              | AWS SES SMTP username                                                                                                                                                                                                  |
| `AWS_SES_SMTP_PASS`              | AWS SES SMTP password                                                                                                                                                                                                  |
| `POSTMARK_SERVER_TOKEN`          | Postmark server token                                                                                                                                                                                                  |
| `EMAIL_TEMPLATE_ALLOWED_DOMAINS` | Optional comma-separated list of HTTPS hostnames from which `email_template_uri` can be fetched. If unset, any HTTPS URL is allowed. If set, templates hosted on unlisted domains are logged as a warning and ignored. |

#### Optional Resend email event logs

ePDS does **not** require Resend: operators can use any SMTP provider. This
provider-specific integration is only for operators who already send through
Resend and choose to log its email webhooks. Without
`RESEND_WEBHOOK_SECRET`, the webhook route is not mounted.

| Variable                | Description                                                                                                                                           |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `RESEND_WEBHOOK_SECRET` | Resend users only. Optional webhook signing secret (`whsec_...`) that enables `POST /webhooks/resend` and structured Resend event logs when provided. |

To opt into email-event logging for email sent through Resend:

1. In the Resend dashboard, register `https://<AUTH_HOSTNAME>/webhooks/resend`.
2. Subscribe it to `email.sent`, `email.delivered`, `email.delivery_delayed`,
   `email.opened`, `email.bounced`, `email.failed`, `email.complained`,
   `email.suppressed`, and `email.scheduled`.
3. To receive `email.opened`, enable Resend open tracking for the sending domain
   and configure its tracking CNAME. Resend inserts the tracking pixel; ePDS
   does not alter email HTML. Without tracking, the other events still work.
4. Set `RESEND_WEBHOOK_SECRET` to that endpoint's signing secret and redeploy
   the auth service.
5. Send a test sign-in code through the production SMTP configuration and
   confirm that `email.sent` and `email.delivered` reach the receiver. If open
   tracking is enabled, open the message and confirm `email.opened` also arrives.
   Resend's documentation does not explicitly guarantee that SMTP-submitted
   email emits webhooks, so verify this before relying on the logs.

Resend webhooks cover the whole Resend account rather than one sending domain.
The receiver parses each event's `data.from` address and logs it only when it
exactly matches this ePDS instance's `SMTP_FROM`; events for other senders are
acknowledged without logging their payload. ePDS instances sharing a Resend
account must therefore use distinct `SMTP_FROM` addresses. Events cannot be
separated when multiple instances use the same sender address.

The receiver verifies the Svix signature against the raw request body and emits
a provider-neutral log schema: `provider`, `eventId`, `eventType`, `occurredAt`,
`messageId`, `email`, and `subject`. Any sign-in code in `subject` is replaced
with `[REDACTED]` to prevent it from reaching logs while preserving the rest of
the subject. Resend event types are normalized to `sent`, `delivered`, `delayed`,
`opened`, `bounced`, `failed`, `complained`, `suppressed`, or `scheduled`.
`Delayed`, `complained`, and `suppressed` events use `warn`; the rest use `info`.
An `opened` event means the tracking pixel was fetched, which can be caused or
suppressed by mail-client privacy features and is not proof that the recipient
read the message. Signed `email.clicked` and inbound `email.received` events are
acknowledged without logging their payloads, preventing retries if the Resend
endpoint is accidentally subscribed to them. No webhook data is persisted by
ePDS. The
provider-specific rate limit permits 300 webhook requests per minute per source
IP.

Resend retries carry the same source event ID, logged as `eventId`, and events
may arrive out of order. Log analysis should deduplicate by `eventId`, order
each `messageId` by `occurredAt`, and subtract `sent` from `delivered` to
calculate delivery latency.

### Database

| Variable      | Description                                                    |
| ------------- | -------------------------------------------------------------- |
| `DB_LOCATION` | Path to the ePDS SQLite database (default `/data/epds.sqlite`) |

## Demo

> All variables in this section are set on the **demo** service only.

The demo is standalone — it does not share variables with pds-core or
auth-service.

| Variable         | Description                                                                          |
| ---------------- | ------------------------------------------------------------------------------------ |
| `PUBLIC_URL`     | Public URL of the demo app (used for OAuth `client_id` and `redirect_uri`)           |
| `PDS_URL`        | URL of the ePDS instance to authenticate against                                     |
| `AUTH_ENDPOINT`  | Auth service's OAuth authorize URL (e.g. `https://auth.pds.example/oauth/authorize`) |
| `SESSION_SECRET` | Session signing secret — generate with `openssl rand -base64 32`                     |

Optional:

| Variable            | Description                                                                                                                                                                                     |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EPDS_CLIENT_THEME` | Named theme preset for the demo's own pages. When set, the demo renders with the preset's colour scheme and serves matching `branding.css` in its client metadata. Unset = default light theme. |
| `EPDS_CLIENT_NAME`  | Display name shown in the demo UI header (default `ePDS Demo`).                                                                                                                                 |
| `PLC_DIRECTORY_URL` | PLC directory for DID-to-handle resolution (default `https://plc.directory`).                                                                                                                   |

## Docker / Caddy

> These variables are for the Caddy reverse-proxy container only (not applicable on Railway).

| Variable        | Description                                                |
| --------------- | ---------------------------------------------------------- |
| `PDS_UPSTREAM`  | Override PDS reverse proxy upstream (default `core:3000`)  |
| `AUTH_UPSTREAM` | Override auth reverse proxy upstream (default `auth:3001`) |

## Runtime

> Set on **pds-core**.

| Variable       | Description                    |
| -------------- | ------------------------------ |
| `PDS_DEV_MODE` | Set to `true` for PDS dev mode |
