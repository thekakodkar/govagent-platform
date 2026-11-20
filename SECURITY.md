# Security

govagent-platform is a private control plane. This document describes what it enforces, what it
assumes of its environment, and how to report a problem.

## Reporting a vulnerability

Do not open a public issue. Email the maintainers privately (the repository owner, Niraj Kakodkar,
via the contact on the GitHub profile) with the affected version, reproduction steps and impact.
Expect an acknowledgement within three working days. Fixes ship as a patch release of the private
image; there is no public package to update.

## What the platform enforces

**Tenant isolation.** One shared database with one schema per concern and row-level security
*forced* on every tenant table. The API connects as `govagent_app` (`NOBYPASSRLS`, not superuser).
Each request sets `app.tenant_id` / actor scope for its transaction, and policies fail closed when
unset. The suite includes tests that attack the boundary directly (cross-tenant reads and writes,
missing scope, the app role trying to bypass). Dedicated-database routing is intentionally not
offered.

**Append-only evidence.** `audit_events` and `fiscal_ledger_entries` grant only `INSERT` and
`SELECT` to the app role. Migrations are additive and never rewrite or delete them. Retention purge
archives execution snapshots and leaves audit and ledger rows alone.

**Authentication.** Passwords are hashed with bcrypt; login does a dummy hash for unknown users so
timing does not reveal accounts, and failed sign-ins are rate limited per client address and per client-address-plus-account pair
(`PLATFORM_LOGIN_RATE_LIMIT` failures in `PLATFORM_LOGIN_RATE_WINDOW_SECONDS`, then 429 with `Retry-After`).
The counters live in each process, so with N replicas the effective limit is N times higher and a
spread-out guessing attack is not throttled; also rate limit `POST /platform/v1/session` at the ingress. Sessions are HMAC-signed,
expire (`PLATFORM_SESSION_TTL_SECONDS`, default 8 h), live in an `HttpOnly`, `SameSite=Strict`,
`Secure` (production) cookie, and are re-checked against the identity status on every request, so
disabling an account ends its sessions immediately. Nothing in the browser stores a token.

**CSRF and CORS.** No CORS middleware. State-changing requests carrying a foreign `Origin`, or a
cross-site `Sec-Fetch-Site`, are refused with 403. Add origins to `PLATFORM_ALLOWED_ORIGINS` only
for a separate front end.

**Origin lock and client addresses.** Set `PLATFORM_ORIGIN_SECRET` and have the trusted proxy or
CDN add the same value as the `X-Govagent-Origin` request header. Every request except `/healthz`
and `/readyz` is then rejected with a plain 403 unless the header matches, so callers that skip the
proxy (for example by hitting the origin hostname) never reach login or the database. Bypass
attempts are counted and logged at most once per client address every ten minutes (`ORIGIN_BYPASS_BLOCKED`);
the secret is stripped before the rest of the app sees the request. Failed sign-ins and the HTTP
access log include the resolved client address, user agent and path; they are not written to
`audit_events`. Client addresses for rate limits take `PLATFORM_TRUSTED_PROXY_HOPS` (default 1)
from the right of `X-Forwarded-For` when `PLATFORM_TRUST_PROXY_HEADERS` is on, and use
`CF-Connecting-IP` only when the origin lock has already accepted the request. Optional
`PLATFORM_BLOCKED_CIDRS` (comma-separated) refuses matching client addresses with 403.

**Headers and limits.** CSP, `X-Content-Type-Options`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Permissions-Policy`, COOP/CORP, `Cache-Control: no-store` on API
responses, HSTS in production. Request bodies are capped (`PLATFORM_MAX_BODY_BYTES`). `/docs` and
the OpenAPI schema are off in production.

**Secrets.** Read from the environment only. In production mode the API refuses to start with a
short, default or example session secret, a database URL with a known local password, the stub OIDC
provider enabled, or `PLATFORM_COOKIE_SECURE=false`. The stub OIDC sign-in (which trusts a caller-
supplied subject) is unavailable in production. OIDC client secrets are stored as locators
(`secret://`, `vault://`), never as values. The API container needs only the restricted
`govagent_app` URL; the owner credentials belong to the one-shot migration job.

**Tenant boundary for people.** Identities are global, so enrolling one in a tenant is restricted to
accounts that tenant created itself (the tenant's own audit trail is the proof). A tenant admin cannot
enrol another organisation's user by id, email or SCIM, and cannot change members of a shared system role
through SCIM without `tenant.roles.write`.

**Runtime authority.** The control plane authorizes tool calls and records the decision; it never
executes tenant tool code. The tool allow-list, the per-transaction cap, fiscal ceilings and
human approvals for high-risk tools are enforced before any decision of `allowed`.

**Licensing and billing.** Licenses are compact JWS tokens signed with Ed25519; verification accepts only
`EdDSA` (no `none`, no HMAC downgrade) against public keys shipped in the image or set by the operator, and
never fetches keys over the network. The signing key exists only in the cloud registry. Stripe runs in test
mode only: a key that is not `sk_test_`/`rk_test_` stops startup, secrets are read from the environment and are
excluded from `repr` and logs. The webhook has no session; it verifies `Stripe-Signature` (HMAC-SHA256,
constant-time, 5 minute window), deduplicates by event id, and changes entitlements only after that check.
The license check-in sends four fields (license id, install id, version, seat count) and accepts nothing else;
no prompts, tenants, users or audit rows leave a self-hosted install. License failures degrade to Starter limits
and never remove access to audit data. Feature gates answer 402 on the server; hiding a button is only courtesy.
The platform aids compliance work; packs and evidence are not a certification or legal advice.

**Container.** Non-root (uid 10001), no compilers or `pip` in the final image, read-only root
filesystem supported, all capabilities droppable, model files baked in (no network at runtime),
hash-verified dependency installation, pinned base images, healthcheck, OCI labels.

## Supply chain

CI runs `pip-audit` on the hash-locked runtime dependencies, `npm audit` on the console, a Trivy
scan of the built image (fails on fixable HIGH/CRITICAL), and publishes a CycloneDX SBOM. A weekly
workflow repeats the audits. Release images go to this repository's private GitHub Container
Registry package with provenance. The project is never published to PyPI.

## Known limitations

See "Remaining gaps" in the release notes of the version you run. At 0.8.0: live OIDC code exchange
is not implemented (only the disabled-in-production stub); SCIM requires a cookie session rather
than a bearer token; the login rate limiter is per process, so use ingress limits with several
replicas; sessions are stateless (revocation is by identity status or by rotating
`PLATFORM_SESSION_SECRET`); the CSP allows inline scripts that the Next.js static export emits.
