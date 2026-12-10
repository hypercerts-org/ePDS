import { createLogger, getEpdsVersion, requireEnv } from '@certified-app/shared'
import express from 'express'
import cookieParser from 'cookie-parser'
import * as path from 'node:path'
import { fileURLToPath } from 'node:url'
const __dirname = path.dirname(fileURLToPath(import.meta.url))
import { toNodeHandler } from 'better-auth/node'
import { AuthServiceContext, type AuthServiceConfig } from './context.js'
import { createBetterAuth, runBetterAuthMigrations } from './better-auth.js'
import { csrfProtection } from './middleware/csrf.js'
import { requestRateLimit } from './middleware/rate-limit.js'
import { createLoginPageRouter } from './routes/login-page.js'
import { createRecoveryRouter } from './routes/recovery.js'
import { createAccountLoginRouter } from './routes/account-login.js'
import { createAccountSettingsRouter } from './routes/account-settings.js'
import { createCompleteRouter } from './routes/complete.js'
import { createChooseHandleRouter } from './routes/choose-handle.js'
import { createHeartbeatRouter } from './routes/heartbeat.js'
import { createPreviewRouter } from './routes/preview.js'
import { createPreviewEmailsRouter } from './routes/preview-emails.js'
import {
  createResendWebhookRouter,
  RESEND_WEBHOOK_PATH,
} from './routes/resend-webhook.js'
import { createRootRouter } from './routes/root.js'
import { createAnalyticsRouter } from './routes/analytics.js'
import { createTestHooksRouter } from './routes/test-hooks.js'
import {
  ANALYTICS_EVENT_PATH,
  ANALYTICS_SCRIPT_PATH,
  parsePlausibleConfig,
} from './lib/analytics.js'
import { installTestGoogleTokenEndpoint } from './lib/test-google-token.js'
import { resolveAuthPort } from './lib/resolve-port.js'
import { createSecurityHeadersMiddleware } from './lib/security-headers.js'
import {
  validateOtpCharset,
  validateOtpLength,
} from './lib/otp-config-validation.js'
import { forwardAsyncErrors } from './lib/async-router.js'
import { errorHandler, notFoundHandler } from './lib/error-middleware.js'

const logger = createLogger('auth-service')

export function createAuthService(config: AuthServiceConfig): {
  app: express.Express
  ctx: AuthServiceContext
} {
  const ctx = new AuthServiceContext(config)
  const app = express()
  app.set('trust proxy', 1)

  // Mount better-auth BEFORE express.json() so it can parse its own request bodies.
  // All better-auth endpoints live under /api/auth/*.
  const betterAuthInstance = createBetterAuth(
    ctx.emailSender,
    ctx.db,
    config.otpLength,
    config.otpCharset,
  )
  app.all('/api/auth/*', forwardAsyncErrors(toNodeHandler(betterAuthInstance)))

  // Webhook verification requires the exact request bytes, so mount this
  // before any urlencoded or JSON body parser. It deliberately sits outside
  // browser CSRF protection; authenticity comes from the Svix signature.
  if (config.resendWebhookSecret) {
    app.use(
      RESEND_WEBHOOK_PATH,
      requestRateLimit({
        windowMs: 60_000,
        maxRequests: 300,
        keyPrefix: 'resend-webhook',
      }),
    )
    app.use(
      createResendWebhookRouter(
        config.resendWebhookSecret,
        config.email.from,
        config.otpLength,
        config.otpCharset,
      ),
    )
  }

  // Optional first-party Plausible Analytics proxy (/m/s.js and /m/e).
  // Mounted before express.json() and csrfProtection() because Plausible's
  // browser beacon POSTs text/plain without a CSRF token; the router strips
  // all cookies and only proxies to the configured Plausible origin.
  const plausibleConfig = parsePlausibleConfig(
    config.plausibleScriptUrl ?? process.env.PLAUSIBLE_SCRIPT_URL,
  )
  if (plausibleConfig) {
    const analyticsRateLimit = requestRateLimit({
      windowMs: 60_000,
      maxRequests: 120,
      keyPrefix: 'analytics',
    })
    app.use(ANALYTICS_SCRIPT_PATH, analyticsRateLimit)
    app.use(ANALYTICS_EVENT_PATH, analyticsRateLimit)
    app.use(createAnalyticsRouter(plausibleConfig))
  }

  // Middleware
  app.use(express.urlencoded({ extended: true }))
  app.use(express.json())
  app.use(cookieParser())
  const publicDir = path.resolve(__dirname, '..', 'public')
  app.get('/favicon.ico', (_req, res) => {
    res.sendFile(path.join(publicDir, 'favicon.svg'))
  })
  app.use('/static', express.static(publicDir))

  // Test-only hooks for the e2e suite. Only mounted when EPDS_TEST_HOOKS=1.
  // The router constructor throws if NODE_ENV=production, so a misconfigured
  // prod deployment fails to boot rather than silently exposing the endpoint.
  // Mounted BEFORE csrfProtection because the routes are called by a
  // non-browser test runner and authenticate via x-internal-secret instead;
  // CSRF tokens are not applicable.
  if (process.env.EPDS_TEST_HOOKS === '1') {
    app.use(createTestHooksRouter(config.dbLocation))
    // Lets the e2e suite fake a Google sign-in (lib/test-google-token.ts).
    if (process.env.EPDS_TEST_FAKE_GOOGLE === '1') {
      installTestGoogleTokenEndpoint(process.env.GOOGLE_CLIENT_ID ?? '')
    }
  }

  app.use(csrfProtection())
  app.use(requestRateLimit({ windowMs: 60_000, maxRequests: 60 }))

  // Security headers (X-Frame-Options, CSP, HSTS, etc.). The CSP's
  // img-src is dynamically widened to allow the requesting OAuth
  // client's origin so client-branded login pages can render their
  // logo. See packages/auth-service/src/lib/security-headers.ts.
  //
  // The authFlowLookup hook covers back-navigation from recovery where
  // the URL carries only request_uri — we still want the client's
  // origin in img-src, so fall back to the clientId stored in the
  // persisted auth_flow row.
  app.use(
    createSecurityHeadersMiddleware({
      authFlowLookup: (requestUri) =>
        ctx.db.getAuthFlowByRequestUri(requestUri)?.clientId ?? null,
    }),
  )

  // Routes
  app.use(createRootRouter())
  app.use(createLoginPageRouter(ctx, betterAuthInstance))
  app.use(createRecoveryRouter(ctx, betterAuthInstance))
  app.use(createAccountLoginRouter(betterAuthInstance, ctx))
  app.use(createAccountSettingsRouter(ctx, betterAuthInstance))
  app.use(createCompleteRouter(ctx, betterAuthInstance))
  app.use(createChooseHandleRouter(ctx, betterAuthInstance))
  app.use(createHeartbeatRouter(ctx))
  app.use(createPreviewRouter(ctx))
  app.use(createPreviewEmailsRouter(ctx))

  // Metrics endpoint (protect with admin auth in production)
  app.get('/metrics', (req, res) => {
    const adminPassword = process.env.PDS_ADMIN_PASSWORD
    if (adminPassword) {
      const authHeader = req.headers.authorization
      if (
        !authHeader ||
        authHeader !==
          'Basic ' + Buffer.from('admin:' + adminPassword).toString('base64')
      ) {
        res.status(401).json({ error: 'Unauthorized' })
        return
      }
    }
    const metrics = ctx.db.getMetrics()
    res.json({
      ...metrics,
      uptime: process.uptime(),
      memoryUsage: process.memoryUsage().rss,
      timestamp: Date.now(),
    })
  })

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', service: 'auth', version: getEpdsVersion() })
  })

  app.use(notFoundHandler)
  app.use(errorHandler)

  return { app, ctx }
}

// Entry point when run directly
async function main() {
  // Registered first so a rejection during startup is logged, not fatal.
  // Log-only: route errors are forwarded to errorHandler, so anything that
  // reaches here escaped a code path we do not control (timers, listeners).
  process.on('unhandledRejection', (reason) => {
    logger.error({ err: reason }, 'Unhandled promise rejection')
  })

  const config: AuthServiceConfig = {
    hostname: process.env.AUTH_HOSTNAME || 'auth.localhost',
    port: resolveAuthPort(),
    sessionSecret: requireEnv('AUTH_SESSION_SECRET'),
    epdsCallbackSecret: requireEnv('EPDS_CALLBACK_SECRET'),
    pdsHostname: process.env.PDS_HOSTNAME || 'localhost',
    pdsPublicUrl: process.env.PDS_PUBLIC_URL || 'http://localhost:3000',
    email: {
      provider: (process.env.EMAIL_PROVIDER || 'smtp') as 'smtp',
      smtpHost: process.env.SMTP_HOST || 'localhost',
      smtpPort: parseInt(process.env.SMTP_PORT || '1025', 10),
      smtpUser: process.env.SMTP_USER || undefined,
      smtpPass: process.env.SMTP_PASS || undefined,
      from: process.env.SMTP_FROM || 'noreply@localhost',
      fromName: process.env.SMTP_FROM_NAME || 'ePDS',
    },
    dbLocation: process.env.DB_LOCATION || './data/epds.sqlite',
    otpLength: Number(process.env.OTP_LENGTH ?? '8'),
    otpCharset: (process.env.OTP_CHARSET || 'numeric') as
      | 'numeric'
      | 'alphanumeric',
    resendWebhookSecret: process.env.RESEND_WEBHOOK_SECRET || undefined,
    trustedClients: (process.env.PDS_OAUTH_TRUSTED_CLIENTS || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    // Reuse the same env vars that pds-core (upstream) consumes so the
    // legal links are configured in one place per deployment.
    termsOfServiceUrl: process.env.PDS_TERMS_OF_SERVICE_URL || undefined,
    privacyPolicyUrl: process.env.PDS_PRIVACY_POLICY_URL || undefined,
    legalEntityName: process.env.PDS_LEGAL_ENTITY_NAME || undefined,
    plausibleScriptUrl: process.env.PLAUSIBLE_SCRIPT_URL || undefined,
  }

  logger.info(
    { trustedClients: config.trustedClients },
    'trusted clients configured',
  )

  validateOtpLength(config.otpLength, process.env.OTP_LENGTH)
  config.otpCharset = validateOtpCharset(config.otpCharset)

  await runBetterAuthMigrations(
    config.dbLocation,
    config.hostname,
    config.otpLength,
    config.otpCharset,
  )

  const { app, ctx } = createAuthService(config)

  const server = app.listen(config.port, () => {
    logger.info(
      { port: config.port, hostname: config.hostname },
      'Auth service running',
    )
  })

  const shutdown = () => {
    logger.info('Auth service shutting down')
    server.close()
    ctx.destroy()
    process.exit(0)
  }

  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

// The unhandledRejection listener is log-only, so a startup failure must exit
// non-zero here or the process would end with status 0.
try {
  await main()
} catch (err) {
  logger.fatal({ err }, 'auth-service failed to start')
  process.exit(1)
}
