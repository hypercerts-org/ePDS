---
'ePDS': minor
---

Add optional server-side Plausible Analytics for sign-in funnel and account events.

**Affects:** Operators

**Operators:** Set `PLAUSIBLE_SCRIPT_URL` on the auth service to your Plausible v3 script URL (e.g. `https://analytics.example/js/pa-XXXX.js`) to enable analytics; leave it unset to keep analytics disabled with no outbound requests.

- Tracking is strictly server-side (no client-side script tags, no proxy endpoints, and no changes to auth HTML or CSP). Outbound calls are non-blocking, capped at 32 concurrent requests with a 2 s timeout, paused for 60 s after 5 consecutive failures, and never forward cookies, query strings, or PII.
- Emits `pageview` plus custom events for sign-in funnel stages (`Auth started`, `Session reused`, `OTP sent`, `OTP verified`, `OTP failed`, `Social sign-in started`, `Social sign-in failed`, `Sign in completed`, `Sign up started`, `Handle chosen`, `Sign in timed out`), recovery (`Recovery started`, `Recovery verified`), and account settings (`Account login`, `Backup email added`, `Backup email verified`, `Backup email removed`, `Handle updated`, `Session revoked`, `All sessions revoked`, `Sign out`, `Account deleted`).
