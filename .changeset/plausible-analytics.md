---
'ePDS': minor
---

Add optional Plausible Analytics support with a first-party proxy and server-side sign-in funnel events.

**Affects:** Operators

**Operators:** Set `PLAUSIBLE_SCRIPT_URL` on the auth service to your Plausible v3 script URL (e.g. `https://analytics.example/js/pa-XXXX.js`) to enable analytics; leave it unset to keep analytics disabled with no proxy routes mounted and no outbound requests.

- First-party proxy routes `GET /m/s.js` and `POST /m/e` are mounted on the auth service (stripping all cookies and forwarding only `user-agent` and client IP), so existing CSP directives remain unchanged.
- Server-side custom events are emitted non-blockingly for sign-in funnel stages (`Auth started`, `Session reused`, `OTP sent`, `OTP verified`, `OTP failed`, `Social sign-in started`, `Social sign-in failed`, `Sign in completed`, `Sign up started`, `Handle chosen`, `Sign in timed out`), recovery (`Recovery started`, `Recovery verified`), and account settings actions (`Account login`, `Backup email added`, `Backup email verified`, `Backup email removed`, `Handle updated`, `Session revoked`, `All sessions revoked`, `Sign out`, `Account deleted`), with no PII or query strings sent.
