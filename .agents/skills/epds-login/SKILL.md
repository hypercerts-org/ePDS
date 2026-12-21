---
name: epds-login
description: Implement AT Protocol OAuth login against an ePDS instance with @atproto/oauth-client-node. Covers email-first OTP, hosted email entry, Google sign-in, handle/DID login, the Atmosphere hand-off (epds_handle_login_url with state + iss), client metadata, callbacks, and debugging. Use when building passwordless login against ePDS, adding a "Sign in with Google" button, configuring confidential/public OAuth clients, or integrating NodeOAuthClient.
license: MIT OR Apache-2.0
---

# Implementing ePDS Login

ePDS lets users sign in to AT Protocol apps with an emailed one-time code or,
where the operator has enabled it, with Google. New users receive a DID,
handle, and data repository automatically.

Earlier versions of this skill recommended a hand-rolled OAuth flow. That
guidance is deprecated in favor of `@atproto/oauth-client-node`, which handles
PAR, PKCE, DPoP, token exchange, and OAuth state. The repository's
`packages/demo` client still contains the earlier implementation and is not the
current integration reference.

For protocol-level guidance beyond ePDS specifics—granular scope design,
identity verification after token exchange, session storage, and refresh-token
race handling—read the `atproto-oauth` skill.

## Choose the Login Input

All variants use one `NodeOAuthClient` and converge on the same callback and
`session.did`.

| App provides  | Call                                                                | User experience                         |
| ------------- | ------------------------------------------------------------------- | --------------------------------------- |
| Email         | `authorize(epdsUrl)`, then append URL `login_hint`                  | OTP step immediately                    |
| Nothing       | `authorize(epdsUrl)`                                                | Hosted ePDS login form                  |
| Google button | `authorize(epdsUrl)`, then append URL `epds_social_provider=google` | Straight to Google; no email code       |
| Handle        | `authorize(handle)`                                                 | SDK resolves account; ePDS starts login |
| DID           | `authorize(did)`                                                    | SDK resolves account; ePDS starts login |

`NodeOAuthClient.authorize()` deliberately does not accept `login_hint` in its
options. For email-first login, call `authorize(epdsUrl)` first, then append the
email to the returned authorization URL. This preserves SDK ownership of PAR,
PKCE, DPoP, state, nonce retry, token exchange, and OAuth session storage.

> **ePDS-specific behavior:** Put an email `login_hint` only on the returned
> authorization URL. Never put it in the PAR body. PDS core validates a PAR
> `login_hint` as an AT Protocol handle or DID and rejects an email with
> `Invalid login_hint`; ePDS auth-service accepts email hints from the browser
> authorization request.
>
> Email in a URL may appear in browser history, infrastructure logs, and error
> reports. Do not log authorization URLs. Prefer hosted email entry when that
> exposure is unacceptable, and configure query-string redaction where possible.

## Quick Start

### 1. Client Metadata

Host metadata at the HTTPS URL used as `client_id`. A confidential client is
recommended for server-rendered web applications:

```json
{
  "client_id": "https://yourapp.example.com/client-metadata.json",
  "client_name": "Your App",
  "redirect_uris": ["https://yourapp.example.com/api/oauth/callback"],
  "scope": "atproto include:org.hypercerts.authWrite include:app.certified.authWrite",
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "private_key_jwt",
  "token_endpoint_auth_signing_alg": "ES256",
  "jwks_uri": "https://yourapp.example.com/jwks.json",
  "dpop_bound_access_tokens": true
}
```

`atproto` is mandatory and must come first. Replace example Hypercerts
permission sets with only those your app needs. A permission set containing
`rpc:` service calls also needs `?aud=<service-did>`; percent-encode `#` as
`%23`. Avoid legacy `transition:generic`.

You may replace `jwks_uri` with inline `jwks`; never publish the private `d`
parameter. Read [client-metadata.md](references/client-metadata.md) for public
clients, JWKS generation and rotation, consent behavior, branding, and email
templates.

### 2. Create One OAuth Client

Create a singleton. Its state and session stores must persist across requests;
in-memory stores are unsafe for serverless or multi-instance deployments.
Multi-instance deployments also need a distributed `requestLock` so concurrent
token refreshes for one DID cannot revoke each other.

```typescript
import { NodeOAuthClient } from '@atproto/oauth-client-node'
import { JoseKey } from '@atproto/jwk-jose'

const privateJwk = JSON.parse(process.env.OAUTH_PRIVATE_KEY!)

const client = new NodeOAuthClient({
  // Required across multiple processes. Use a distributed lock implementation.
  requestLock,
  clientMetadata: {
    client_id: 'https://yourapp.example.com/client-metadata.json',
    client_name: 'Your App',
    redirect_uris: ['https://yourapp.example.com/api/oauth/callback'],
    scope:
      'atproto include:org.hypercerts.authWrite include:app.certified.authWrite',
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: 'private_key_jwt',
    token_endpoint_auth_signing_alg: 'ES256',
    jwks_uri: 'https://yourapp.example.com/jwks.json',
    dpop_bound_access_tokens: true,
  },
  keyset: [await JoseKey.fromImportable(privateJwk, privateJwk.kid)],
  stateStore: {
    async set(key, value) {
      /* persist in DB/Redis */
    },
    async get(key) {
      /* retrieve */
    },
    async del(key) {
      /* delete */
    },
  },
  sessionStore: {
    async set(key, value) {
      /* persist in DB/Redis */
    },
    async get(key) {
      /* retrieve */
    },
    async del(key) {
      /* delete */
    },
  },
})
```

A single-process deployment may omit `requestLock`; the SDK then uses only a
process-local fallback and warns that credentials might be revoked. A public
client omits `OAUTH_PRIVATE_KEY`, `keyset`, and confidential-client metadata
fields; read [client-metadata.md](references/client-metadata.md).

If the ePDS itself runs over plain HTTP on your machine, pass `allowHttp: true`.
Never enable it in production. It does not help an app on localhost sign in
against a remote ePDS; see [Test From localhost](#6-test-from-localhost).

### 3. Login Handler

```typescript
const EPDS_URL = process.env.EPDS_URL!

export async function beginLogin(input?: {
  email?: string
  identifier?: string
  forceLogin?: boolean
  google?: boolean
}): Promise<URL> {
  // identifier may be a handle or DID. Without one, use the configured ePDS.
  // Keep prompt in PAR for pds-core, then duplicate it on the returned URL for
  // auth-service's browser-session decision.
  const authorizationUrl = await client.authorize(
    input?.identifier ?? EPDS_URL,
    input?.forceLogin ? { prompt: 'login' } : undefined,
  )

  // Email hints belong on the browser authorization URL, not in PAR.
  if (input?.email) {
    authorizationUrl.searchParams.set('login_hint', input.email)
  }

  // ePDS reads this URL parameter when deciding whether to reuse a browser
  // session. A prompt stored only in PAR does not engage that behavior.
  if (input?.forceLogin) {
    authorizationUrl.searchParams.set('prompt', 'login')
  }

  // "Sign in with Google" on your own page: ePDS redirects straight to
  // Google, with the email (if any) as Google's login hint. See Google
  // Sign-In below for what the client metadata must declare. Only an ePDS
  // with Google enabled acts on this; if `identifier` resolves to any other
  // PDS, Google is not started there.
  if (input?.google) {
    authorizationUrl.searchParams.set('epds_social_provider', 'google')
  }

  return authorizationUrl
}
```

Validate and normalize user input before calling this helper. Redirect the
browser to the returned URL.

### 4. Use One Shared Callback

Email, hosted-form, handle, and DID login should normally use one callback:

```text
/api/oauth/callback
```

`client.callback()` matches `state` to context created by `authorize()`, then
restores issuer, redirect URI, PKCE verifier, and DPoP key before exchanging the
code. Login method does not require a separate callback.

```typescript
const { session, state } = await client.callback(
  new URLSearchParams(callbackQueryString),
)

const userDid = session.did
```

Use a separate callback only when application behavior genuinely differs. In
that case, register both URIs in client metadata and pass the selected URI to
`authorize()` explicitly:

```typescript
const epdsCallbackUri = 'https://yourapp.example.com/api/oauth/epds/callback'

await client.authorize(EPDS_URL, {
  redirect_uri: epdsCallbackUri,
})

// Pass the same non-default URI during code exchange.
await client.callback(callbackParams, {
  redirect_uri: epdsCallbackUri,
})
```

Application-session management is a generic AT Protocol OAuth concern; follow
the `atproto-oauth` skill for that guidance.

### 5. Serve Metadata and JWKS

```typescript
app.get('/client-metadata.json', (_request, response) => {
  response.json(publishedClientMetadata)
})

// Only needed when metadata uses jwks_uri instead of inline jwks.
app.get('/jwks.json', (_request, response) => {
  response.json(client.jwks)
})
```

Serve the original `publishedClientMetadata` object when using ePDS extension
fields such as `branding` or `epds_handle_mode`. SDK validation may omit unknown
extension fields from `client.clientMetadata`.

The ePDS must be able to reach discoverable client metadata and remote JWKS. A
remote ePDS cannot fetch an endpoint bound only to your local machine; use an
HTTPS tunnel or deployed development URL.

### 6. Test From localhost

The metadata above does not work with localhost URLs: the SDK rejects them. Set
`EPDS_URL` to the ePDS you test against (Certified's staging server is
`https://dev.certified.app`) and pick one:

**Loopback client**, for the sign-in flow and sessions. Nothing to publish:

```typescript
import {
  NodeOAuthClient,
  buildAtprotoLoopbackClientMetadata,
} from '@atproto/oauth-client-node'

const client = new NodeOAuthClient({
  clientMetadata: buildAtprotoLoopbackClientMetadata({
    scope: 'atproto', // plus the scopes your app needs
    redirect_uris: ['http://127.0.0.1:3000/api/oauth/callback'],
  }),
  stateStore, // the two stores from step 2; in-memory is fine here
  sessionStore,
})
```

Leave out `keyset`, `private_key_jwt`, and the two routes in step 5. The callback
must use `127.0.0.1` or `[::1]`, not `localhost`. Open the app on that same host,
or its cookies are missing on the callback. Safari also drops `__Host-` cookies
over plain HTTP; remove that prefix and `Secure` for local runs only. Consent
appears on every sign-in.

**HTTPS tunnel**, for your real metadata: logo, handle mode, Google, and signing
key. Keep the confidential client and replace `yourapp.example.com` with a tunnel
hostname that stays the same between runs. Open the app at that address too.
ePDS caches metadata and keys for up to 10 minutes. Custom CSS, email templates,
your name and logo on the consent screen, and skipping consent at sign-up also
need the operator to trust your `client_id`; see
[Local development](references/client-metadata.md#local-development).

Full steps:
[Test from your own machine](https://docs.hypercerts.org/client-integration/sign-in-with-certified#test-from-your-own-machine).

## Forcing Fresh Sign-In

Existing ePDS cookies may lead to account reuse or an account chooser. Put
`prompt=login` in both PAR and the returned authorization URL:

```typescript
const url = await client.authorize(EPDS_URL, { prompt: 'login' })
url.searchParams.set('prompt', 'login')
```

For email-first login, append the email too:

```typescript
const url = await client.authorize(EPDS_URL, { prompt: 'login' })
url.searchParams.set('login_hint', email)
url.searchParams.set('prompt', 'login')
```

The PAR value informs pds-core's authentication guard. ePDS auth-service also
inspects the browser authorization URL when deciding whether to reuse a browser
session, so the URL value is required too.

## Google Sign-In

Google sign-in is available only when the ePDS operator has configured it
(`GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`), and only for clients that opt
in through their metadata:

```json
{
  "epds_social_providers": ["google"]
}
```

With that, the hosted login page shows a "Sign in with Google" button. To put
the button on your own page instead, add `epds_social_provider=google` to the
returned authorization URL, next to any email `login_hint`:

```typescript
const url = await client.authorize(EPDS_URL)
url.searchParams.set('epds_social_provider', 'google')
if (email) url.searchParams.set('login_hint', email) // optional
```

ePDS then redirects the browser straight to Google, without showing its own
login page or sending an email code. Like `login_hint`, the parameter goes on
the returned URL only, never in PAR.

What to expect:

- **Same account as email codes.** A Google sign-in lands on the ePDS account
  for that email address, creating it on first use, and the callback is the
  usual one: `client.callback()` and `session.did`, no Google-specific code.
- **Account chooser.** Google always asks which Google account to use. An
  email `login_hint` pre-selects that account; a handle or DID hint is not
  passed to Google, so the account's email address stays private.
- **Only addresses Google can vouch for.** ePDS accepts Gmail addresses and
  addresses on a Google Workspace organisation's primary domain (the ID
  token's `hd` claim). For any other address, including one on a Workspace
  secondary or alias domain, ePDS returns the user to its login page and asks
  them to sign in with an email code.
- **Cancel or refusal.** The user returns to the ePDS login page with a
  message, not to your callback, and can continue with an email code. ePDS
  does not start Google again on its own.
- **Ignored when unavailable.** If your metadata does not list `google`, or
  the operator has not configured it, the parameter is ignored and the hosted
  login page appears as usual.
- **Fresh sign-in.** Choosing Google skips reuse of an existing ePDS browser
  session, as `prompt=login` does, because the user asked for Google.

## Atmosphere Hand-Off

Users whose account lives on another PDS (for example `alice.bsky.social`)
cannot sign in on ePDS itself. With `epds_handle_login_url` in your client
metadata, the ePDS login page shows "Sign in with Atmosphere"; when the user
enters a handle, ePDS redirects the browser to that URL with:

- `handle`: what the user typed
- `iss`: the ePDS issuer, for example `https://pds.example.com`
- `state`: the `state` from your own PAR for this sign-in. It can be absent
  (for example, the PAR expired or belongs to another client); refuse the
  hand-off when it is.

Treat this as the start of a sign-in and refuse it unless it continues one
you started **in this browser**. Do not rely on the `Referer` header; ePDS
sends `Referrer-Policy: no-referrer`.

`NodeOAuthClient` stores `{ iss, appState, ... }` in your `stateStore` under
the `state` it sends in PAR. Bind that to the browser by passing a random
`appState` and keeping the same value in a cookie. The example reads the store
back, so hoist it out of the Quick Start constructor into a
`const stateStore` and pass that same instance to `NodeOAuthClient`.

`refuse`, `redirect`, `timingSafeEqualStr`, `normalizeHandle`,
`newBrowserNonceAndCookie`, `setCookie` and `clearCookie` are app-specific
helpers (your framework or your code), not part of the SDK.

```typescript
// Issuer from `issuer` in $EPDS_URL/.well-known/oauth-authorization-server
const EPDS_ISSUER = 'https://pds.example.com'

// Starting any ePDS sign-in
const browserNonce = randomBytes(32).toString('base64url')
const url = await client.authorize(EPDS_URL, { state: browserNonce })
setCookie('epds_signin', browserNonce, {
  httpOnly: true,
  secure: true,
  sameSite: 'lax', // 'strict' is not sent on the cross-site hand-off
  maxAge: 15 * 60,
})
// ...then redirect the browser to `url`

// GET <epds_handle_login_url>?handle=&iss=&state=
export async function handoff(query: URLSearchParams, cookieNonce?: string) {
  const state = query.get('state')
  const iss = query.get('iss')
  const handle = query.get('handle')
  if (!state || !iss || !handle || !cookieNonce) throw refuse()

  const saved = await stateStore.get(state) // same store you gave NodeOAuthClient
  if (!saved) throw refuse() // unknown, expired or already used
  if (!timingSafeEqualStr(saved.appState ?? '', cookieNonce)) throw refuse()
  if (iss !== EPDS_ISSUER || saved.iss !== EPDS_ISSUER) throw refuse()

  // Single use. Delete only after the checks, so a request without the
  // cookie cannot burn a real user's state. The delete must report whether
  // it removed the row, so two concurrent requests cannot both succeed.
  // `deleteIfPresent` is a helper on YOUR store (not part of SimpleStore).
  if (!(await stateStore.deleteIfPresent(state))) throw refuse()
  clearCookie('epds_signin')

  const next = await client.authorize(normalizeHandle(handle), {
    state: newBrowserNonceAndCookie(),
  })
  return redirect(next.toString())
}
```

`SimpleStore.del()` returns nothing, so the SDK interface cannot tell you
whether you won a race. `deleteIfPresent` is therefore a method you add to your
own store: it deletes the row and returns whether it removed one (for example
SQL `DELETE FROM oauth_state WHERE key = $1 RETURNING key`, true when a row
came back). Refuse unless it returned true, as above. Do not delete before the checks: a request with the wrong cookie would
then destroy a real user's pending sign-in.

`packages/demo/src/app/api/oauth/handoff/route.ts` implements the same state
and `iss` checks without the SDK: its PAR `state` is already in a signed,
httpOnly cookie, so it compares `state` with that cookie and clears the cookie
on accept. This is **not** atomic single use: the demo has no server-side
store, so two concurrent requests carrying the same valid cookie can both pass
before the browser applies the deletion, and each starts a new OAuth flow. A
sequential replay fails once the cookie is gone. If you need strict single use,
consume `state` atomically in a store, as in the snippet above.

Why each check matters:

- **Cookie match:** a lookup in your store alone is not enough. Anyone can
  start a sign-in to get a valid `state` and send its hand-off link to a
  victim, signing the victim in as the attacker.
- **`iss`:** your store also holds pending sign-ins for other servers;
  only accept states that were started against this ePDS.
- **Single use:** stops the same link being replayed.

Known limit: the handle is not bound to `state`. Someone who learns a
victim's still-pending `state` could swap in another handle; keep `state`
out of logs and analytics on this route, and redirect immediately.

## Verification

Check authorization-server discovery:

```bash
curl -fsS "$EPDS_URL/.well-known/oauth-authorization-server" \
  | python3 -m json.tool
```

Confirm metadata contains exact callback URI and expected scope:

```bash
curl -fsS "https://yourapp.example.com/client-metadata.json" \
  | python3 -m json.tool
```

When metadata uses `jwks_uri`, confirm that endpoint exposes no private `d`
value:

```bash
curl -fsS "https://yourapp.example.com/jwks.json" \
  | python3 -m json.tool
```

Skip this endpoint check when metadata contains inline `jwks`; inspect those
inline keys instead.

Test login endpoint without following redirects. Expect a `3xx` response whose
`Location` points to ePDS authorization endpoint and contains `request_uri`:

```bash
curl -sS -o /dev/null -D - \
  "https://yourapp.example.com/api/oauth/login?email=user%40example.com"
```

For email-first login, confirm `Location` also contains encoded `login_hint`.
For a Google button, confirm it contains `epds_social_provider=google`; then
request that `Location` without following redirects and expect a `302` to
`https://accounts.google.com/`. A `200` is the login page instead: either ePDS
ignored the parameter (check `epds_social_providers` in your metadata and ask
whether the operator enabled Google), or it could not start Google and the page
says so. Never print OAuth tokens, private JWKs, cookies, or store contents
while debugging.

## Common Failures

| Failure                                                                                                                          | Likely cause                                                                 | Fix                                                                                                         |
| -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `Invalid login_hint` during PAR                                                                                                  | Email included in PAR body                                                   | Append email only after `authorize()` returns                                                               |
| Fresh-login request still shows chooser                                                                                          | `prompt=login` exists only in PAR                                            | Append it to returned authorization URL                                                                     |
| `Invalid redirect_uri`                                                                                                           | Callback missing from metadata, or wrong URI selected                        | Register exact URI; pass `redirect_uri` when not using first entry                                          |
| `client_id not found`                                                                                                            | ePDS cannot fetch metadata URL                                               | Use reachable HTTPS metadata URL or supported loopback client metadata                                      |
| Callback returns 401 or loses state                                                                                              | In-memory store lost or request reached another instance                     | Use shared persistent state and session stores                                                              |
| Consent appears every login                                                                                                      | Public untrusted client                                                      | Use `private_key_jwt` or operator trust configuration. Expected with a loopback client; use an HTTPS tunnel |
| `Use of "localhost" hostname is not allowed`, `URL must use the "https:" protocol`, or `https: URL must not use a loopback host` | localhost URL in client metadata                                             | See [Test From localhost](#6-test-from-localhost)                                                           |
| New account has no profile                                                                                                       | Profile record has not been created                                          | Use DID as display fallback; resolve handle separately when needed                                          |
| OTP never arrives                                                                                                                | Unknown email, delivery delay, or ePDS mail configuration                    | Verify address and inspect ePDS operator logs without exposing secrets                                      |
| Google button shows ePDS login page                                                                                              | `google` missing from `epds_social_providers`, or not configured by operator | Add it to client metadata; ask the operator whether Google is enabled                                       |
| Google returns user to email-code page                                                                                           | Address is not Gmail or on the Workspace organisation's primary domain       | Expected: ePDS only trusts addresses Google is authoritative for                                            |

## Handles

New users receive a handle during signup. With `epds_handle_mode` set to
`picker` or `picker-with-random`, they can choose a local part of 5–20
characters using letters, numbers, and hyphens. With `random`, ePDS assigns the
handle without showing a picker. Handles are not derived from email addresses.

Do not expect `OAuthSession` to expose `session.handle`; its stable identity is
`session.did`. Resolve current handle through an AT Protocol identity resolver
when needed.

## ePDS Endpoint Discovery

Do not hard-code PAR, authorization, or token endpoints. `NodeOAuthClient`
discovers them through OAuth authorization-server metadata. ePDS commonly uses
separate PDS and auth-service hostnames; that is normal.

## Reference Files

- [Client metadata](references/client-metadata.md): confidential/public clients, JWKS, branding, email templates, local development
- [Flow walkthrough](references/flows.md): hosted-form, email-first, and Google login examples
- [PKCE and DPoP](references/dpop-pkce.md): responsibilities handled by `NodeOAuthClient`
