# Deployment runbook

The platform ships as one private container image (API plus the static console on one origin) and
needs PostgreSQL 14 or newer (16 is what CI and compose use). It is never published to PyPI. Build it, push it to your own
registry (the release workflow pushes tagged builds to this repository's private GHCR package) and
run it with a migration step that is separate from the API.

```
docker build --build-arg VERSION=0.8.0 --build-arg REVISION=$(git rev-parse HEAD) -t govagent-platform:0.8.0 .
```

Always deploy a versioned tag (`0.8.0`) or a digest, never `latest`.

## 1. Prerequisites

| | |
| --- | --- |
| PostgreSQL | 14+, TLS on, a database `govagent_platform`. Backups enabled (section 7). |
| Reverse proxy | Terminates TLS, forwards `X-Forwarded-For` / `X-Forwarded-Proto`, adds its own request limits. |
| Memory | About 3 GB per API process. The first evaluation of an agent loads Presidio and the sentence-transformer. |
| Secrets store | Anything that can inject environment variables (Kubernetes Secret, Vault agent, SSM, ...). |

## 2. Secrets and configuration

Generate every secret: `python -c "import secrets; print(secrets.token_urlsafe(48))"`.

| Variable | Used by | Notes |
| --- | --- | --- |
| `PLATFORM_ENVIRONMENT=production` | all | Turns on the checks below. Any other value is non-production. |
| `PLATFORM_APP_DATABASE_URL` | API | `govagent_app` role. The only database credential the API holds. Add `?sslmode=require`. |
| `PLATFORM_DATABASE_URL` | migrate job | Owner/superuser. Not set on the API. |
| `PLATFORM_OWNER_PASSWORD`, `PLATFORM_APP_PASSWORD` | first migration | Passwords for `govagent_owner` and `govagent_app`. Refused if they are known local values. |
| `PLATFORM_SESSION_SECRET` | API | 32+ characters. Rotating it signs everyone out. |
| `PLATFORM_BOOTSTRAP_EMAIL`, `PLATFORM_BOOTSTRAP_PASSWORD` | API, first start only | Creates the first operator (12+ characters in production). Remove afterwards. |
| `PLATFORM_COOKIE_SECURE` | API | Defaults to true in production. |
| `PLATFORM_TRUST_PROXY_HEADERS` | API | `true` only behind a proxy you control, so rate limits see the real client address. |
| `PLATFORM_TRUSTED_PROXY_HOPS` | API | How many proxy hops to trust in `X-Forwarded-For`, counted from the right. Default 1. Ignored unless `PLATFORM_TRUST_PROXY_HEADERS` is on. |
| `PLATFORM_ORIGIN_SECRET` | API | Optional. When set, the API only accepts requests (except `/healthz` and `/readyz`) that carry the same value in `X-Govagent-Origin`. Have the CDN or proxy add that header. 32+ characters in production. |
| `PLATFORM_BLOCKED_CIDRS` | API | Optional comma-separated list of IPs or CIDRs to refuse with 403. |
| `PLATFORM_ALLOWED_ORIGINS` | API | Comma-separated. Empty (same origin) in the normal layout. |
| `PLATFORM_SESSION_TTL_SECONDS` | API | Default 28800. |
| `PLATFORM_LOGIN_RATE_LIMIT`, `PLATFORM_LOGIN_RATE_WINDOW_SECONDS` | API | Failed sign-ins before 429: default 10 per 300 s, per client address and per account. |
| `PLATFORM_LOGIN_ACCOUNT_RATE_LIMIT` | API | Optional, default 0 (off). Failed sign-ins per account across all client addresses before 429, so a botnet rotating IPs cannot keep guessing one password. Setting it lets an attacker lock a known account out for the window; use a value well above `PLATFORM_LOGIN_RATE_LIMIT` (for example 30). |
| `PLATFORM_MAX_BODY_BYTES` | API | Default 1 MiB. |
| `PLATFORM_DB_POOL_SIZE`, `PLATFORM_DB_MAX_OVERFLOW`, `PLATFORM_DB_POOL_TIMEOUT_SECONDS`, `PLATFORM_DB_POOL_RECYCLE_SECONDS`, `PLATFORM_DB_STATEMENT_TIMEOUT_MS` | API | Defaults 10 / 10 / 30 / 1800 / 30000. Size so `workers x (pool + overflow)` stays under Postgres `max_connections`. |
| `PLATFORM_WORKERS` | container | Uvicorn workers, default 1. Each worker loads the models. Prefer more replicas. |
| `PLATFORM_SHUTDOWN_TIMEOUT` | container | Graceful drain, seconds, default 30. Keep the orchestrator grace period above it. |
| `PLATFORM_ENABLE_DOCS` | API | Off in production. |
| `PLATFORM_ALLOW_STUB_OIDC` | API | Must stay false in production (startup fails otherwise). |
| `PLATFORM_LLM_PROVIDER` / `PLATFORM_LLM_MODEL` | API | `scripted` (default), `ollama`, `openai`, `azure_openai`, `anthropic`. Credentials: `OPENAI_API_KEY`, `AZURE_OPENAI_API_KEY` + `AZURE_OPENAI_ENDPOINT`, `ANTHROPIC_API_KEY`, `OLLAMA_BASE_URL`. |
| `PLATFORM_LOG_LEVEL`, `PLATFORM_LOG_FORMAT` | API | `INFO`, `json` (or `text`). |
| `PLATFORM_METRICS_ENABLED`, `PLATFORM_METRICS_TOKEN` | API | `/metrics` is 404 unless enabled; a bearer token is required when it is. |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`, `OTEL_SDK_DISABLED` | API | Standard OpenTelemetry variables; tracing is off without an endpoint. |
| `PLATFORM_DATA_DIR` | API | Writable scratch directory (default `/var/lib/govagent-platform` in the image). |

### Licensing, tiers and billing

| Variable | Used by | Notes |
| --- | --- | --- |
| `PLATFORM_DEPLOYMENT` | API | `cloud` (default, the registry) or `self_hosted`. |
| `PLATFORM_LICENSE_SIGNING_KEY` | cloud registry only | Ed25519 private key (PEM, `\n` escapes allowed). Create with `python -m govagent_platform.cli license-keygen --private-out key.pem`. Never on a self-hosted install, never in git. |
| `PLATFORM_LICENSE_PUBLIC_KEYS` | all | Extra trusted public keys (PEM). The shipped key list is `govagent_platform/licensing/public_keys.json`; commit the public half of your key there so installs verify offline. |
| `PLATFORM_LICENSE_KEY` | self-hosted | The signed license token (or `PUT /platform/v1/install-license`). |
| `PLATFORM_LICENSE_SERVER_URL` | self-hosted | Registry base URL for the daily check-in. Empty means no check-in (offline; the license still verifies until it expires plus grace). |
| `PLATFORM_LICENSE_GRACE_DAYS`, `PLATFORM_LICENSE_CHECKIN_HOURS` | all | Default 14 days, 24 hours. After grace the install runs on Starter limits; it never locks out audit access. |
| `STRIPE_SECRET_KEY` | cloud registry | Test mode only: `sk_test_` or `rk_test_`, anything else is refused at startup. |
| `STRIPE_WEBHOOK_SECRET` | cloud registry | `whsec_...` of the webhook endpoint `https://<host>/billing/v1/stripe/webhook`. |
| `STRIPE_PRICE_<TIER>_<MONTH\|YEAR>` | cloud registry | Price ids, for example `STRIPE_PRICE_BUSINESS_MONTH=price_...`. Tiers: `BUSINESS`, `ENTERPRISE` (and `STARTER` if you sell it). |
| `PLATFORM_PUBLIC_BASE_URL` | cloud registry | Public https origin, used for the Checkout and Portal return links. |

Stripe setup (test mode): create a product per tier with monthly and yearly prices, turn on Stripe Tax and
the Customer Portal, add the webhook endpoint with the events `checkout.session.completed`,
`customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted` and
`invoice.payment_failed`. A self-hosted install only needs the license variables and outbound HTTPS to the
registry (four fields: license id, install id, version, seat count). No customer AI data leaves it.

The library's own JSONL audit file is disabled (`GOVAGENT_DISABLE_AUDIT_LOG=1` in the image). The
platform writes its audit trail to the `audit_events` table instead.

## 3. Migrate, then start

Run migrations once per release with the owner URL, then start the API with `PLATFORM_RUN_MIGRATIONS=false`.
The migration step takes an advisory lock, so it is safe if two run at once. Migrations are additive:
they never drop or rewrite `audit_events` or `fiscal_ledger_entries`.

Docker Compose (single host): `docker-compose.prod.yml` and `deploy/prod.env.example` do exactly this
(`migrate` job, then `platform-api`, read-only filesystem, dropped capabilities, healthcheck).

```
cp deploy/prod.env.example .env && $EDITOR .env
docker compose -f docker-compose.prod.yml up -d --wait
```

Kubernetes / Helm: `deploy/helm/govagent-platform` is a minimal chart: a pre-install/upgrade migration
Job, a Deployment with probes and a restricted security context, a Service, and an optional Ingress.
Supply secrets as an existing Secret (`existingSecret`), not in values.

```
helm upgrade --install govagent-platform deploy/helm/govagent-platform \
  --set image.repository=ghcr.io/thekakodkar/govagent-platform --set image.tag=0.8.0 \
  --set existingSecret=govagent-platform-secrets
```

## 4. Probes and observability

| Endpoint | Use |
| --- | --- |
| `GET /healthz` | Liveness. Never touches the database. |
| `GET /readyz` | Readiness. 503 when the database is down or the schema is behind this build. |
| `GET /version` | Platform and library versions. |
| `GET /metrics` | Prometheus text, if enabled: `platform_http_requests_total`, `platform_http_request_duration_seconds`, `platform_evaluations_total`, `platform_login_failures_total`, `platform_rate_limited_total`. |

Logs are one JSON object per line on stdout with `request_id` (also returned as `X-Request-ID`
and stored on audit events), `tenant_id` and route labels. Never log request bodies; the platform
does not. Set `OTEL_EXPORTER_OTLP_ENDPOINT` for traces.

## 5. First operator and tenants

With `PLATFORM_BOOTSTRAP_EMAIL` / `PLATFORM_BOOTSTRAP_PASSWORD` set, the first start creates one
operator and later starts leave it alone. Sign in, create a tenant, provision its first admin,
activate a global floor policy. Unset the bootstrap variables afterwards.

## 6. TLS and proxy

Terminate TLS at the proxy. Forward `Host`, `X-Forwarded-For`, `X-Forwarded-Proto`. Set
`PLATFORM_TRUST_PROXY_HEADERS=true` only when nothing but the proxy can reach the container. Do not
publish port 8070 publicly. Add proxy-level rate limits on `/platform/v1/session`; the in-app limiter is
per process.

If a CDN sits in front of the origin, also set `PLATFORM_ORIGIN_SECRET` to a long random value and
add a request-header rule that sets `X-Govagent-Origin` to the same secret on every request that
passes through the CDN. That closes the path where an attacker calls the origin hostname directly
(and spoofs `Host` or `X-Forwarded-For`). Keep `/healthz` (and `/readyz`, for Kubernetes probes)
pointed at the container; those two paths stay open without the header. When the origin lock is on,
`CF-Connecting-IP` is used as the client address. Optional `PLATFORM_BLOCKED_CIDRS` then blocks
visitor networks at the app as well as at the CDN.

Cloudflare example (free plan is enough):

1. Generate the secret: `python -c "import secrets; print(secrets.token_urlsafe(48))"` and set it as
   `PLATFORM_ORIGIN_SECRET` on the API (Helm: key `PLATFORM_ORIGIN_SECRET` in `existingSecret`;
   compose: `.env`).
2. In Cloudflare, Rules > Transform Rules > Modify Request Header > Create rule. Match the API
   hostname (for example `http.host eq "govagent.example.com"`), then *Set static* header
   `X-Govagent-Origin` to the same value. Deploy it. The proxy (orange cloud) must be on for the
   hostname, otherwise the header is never added.
3. Restart the API and check: a request through Cloudflare works, a request straight to the origin
   hostname gets `403 Forbidden`, and `/healthz` still answers on the origin. Remove any public
   provider hostname (for example `*.up.railway.app`) you do not need.
4. Optional: a Cloudflare custom rule (Security > Security rules > Custom rules) that blocks
   abusive networks, for example `(ip.src.country eq "T1")` for Tor, plus
   `PLATFORM_BLOCKED_CIDRS` for the same ranges at the app.

To rotate the secret, update the Cloudflare rule and the API variable together; requests in between
receive 403.

## 7. Backups and restore

* Back up the `govagent_platform` database (managed snapshots or `pg_dump -Fc`). It holds everything,
  including the append-only audit and ledger tables; treat backups as sensitive.
* Test restores: restore into a scratch instance, run `entrypoint.sh migrate` (a no-op at the same
  revision) and check `/readyz`.
* Point-in-time recovery is recommended; the audit trail is the system of record.
* The role passwords live in your secrets store. After a restore the roles exist already; the migration
  does not reset their passwords.
* Rotating a role password: `ALTER ROLE govagent_app PASSWORD '...'`, update the secret, roll the API.
  Rotate `govagent_owner` the same way and update the migrate job's URL.

## 8. Shutdown and scaling

The container traps SIGTERM through uvicorn and drains for `PLATFORM_SHUTDOWN_TIMEOUT` seconds. Give
the orchestrator a longer grace period (the prod compose file uses 40 s). Replicas are stateless; sessions
are signed cookies, so any replica can serve any request.

## 9. Pre-flight checklist

- [ ] `PLATFORM_ENVIRONMENT=production`; the API starts (it refuses weak values).
- [ ] `/readyz` is 200; `/docs` is 404; HTTPS and HSTS visible at the proxy.
- [ ] API pods hold only `PLATFORM_APP_DATABASE_URL`; owner URL only in the migrate job.
- [ ] Bootstrap variables removed after the first operator exists.
- [ ] Backups and a restore test; alerting on `/readyz` and the login failure counter.
