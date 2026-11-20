# govagent-platform changelog

## Unreleased

## 0.8.0 (2026-11-20)

Security release. No schema change, no migration. Requires `govagent>=3.5.1`. Upgrade notes: `docs/upgrade.md`.
Image: `ghcr.io/thekakodkar/govagent-platform:0.8.0` (private).

Abuse-path hardening (no schema change). All new controls are off until you set the matching
environment variable, so existing deployments keep their current behaviour.

- **Origin lock:** set `PLATFORM_ORIGIN_SECRET` and a proxy/CDN request-header rule for
  `X-Govagent-Origin`. Requests that skip the proxy receive a cheap 403; `/healthz` and `/readyz`
  stay open for probes. Production logs a warning when the lock is off.
- **Client addresses:** `PLATFORM_TRUSTED_PROXY_HOPS` (default 1) selects the trusted
  `X-Forwarded-For` hop; `CF-Connecting-IP` is honoured only after the origin lock accepts the
  request. Optional `PLATFORM_BLOCKED_CIDRS` blocks listed networks. Access logs and failed
  sign-in warnings now include the client address, path and user agent.
- **Login throttle:** optional `PLATFORM_LOGIN_ACCOUNT_RATE_LIMIT` (default off) throttles failed
  sign-ins per account across all client addresses. The in-memory limiter no longer stores keys on
  read and drops stale entries once it tracks more than 50,000, so IP rotation cannot grow memory.

Security review fixes (no schema change).

- **Tenant boundary:** a tenant admin can no longer enrol another organisation's identity through `POST /tenant/v1/memberships` or SCIM `POST /Users` (it also stops a foreign account being locked out of password login). Only identities the tenant created, or already has a membership row for, can be enrolled.
- **SCIM:** changing the members of a shared system role (`tenant_admin`, `tenant_auditor`) now needs `tenant.roles.write`, not just `tenant.users.write`.
- **Licensing:** re-installing the same token no longer clears a revocation or resets the check-in clock; a registry reply carrying a token for a different license is ignored.
- **Config:** `PLATFORM_ENVIRONMENT=prod|prd|live|release` is refused instead of silently running with development defaults; production requires https for `PLATFORM_PUBLIC_BASE_URL` (with Stripe) and `PLATFORM_LICENSE_SERVER_URL`; OIDC issuers must be https in production.
- **Bootstrap:** the published local operator password is accepted only when `PLATFORM_ENVIRONMENT` is explicitly `local`, `test`, `development` or `dev`. An unset or misspelled value now refuses to create the operator.
- **Public sign-in list** (`GET /platform/v1/session/oidc/providers`) no longer returns tenant ids or client ids.
- **Input bounds:** evaluate tasks are capped at 50,000 characters; CloudWatch sink locators must be valid log-group names.

## 0.7.0

EU AI Act policy packs, licensing, billing, tiers and roles. Design: `docs/design/licensing-billing-policies.md`. Upgrade notes: `docs/upgrade.md`.

### Policy packs
- Five built-in packs, one switch each per tenant: Prohibited practices (Art. 5, Starter), High-risk controls (Art. 9-15), Transparency (Art. 50), GPAI obligations, GDPR overlay (Business). Enterprise tenants can add custom packs with the same schema.
- Packs only tighten: keyword blocks (status `blocked`, reason `PACK:<id>:<category>`), forced approval for chosen risk levels, extra privacy entities, an AI disclosure on responses.
- Evidence is collected from existing rows (executions, approvals) since the pack was enabled, shown in the console and added to the compliance dossier (`policy_packs`, `export_sha256`) with a not-a-certification disclaimer and each pack's residual gaps.

### Licensing and hybrid install
- One image, `PLATFORM_DEPLOYMENT=cloud|self_hosted`. Licenses are Ed25519-signed JWS tokens issued by the cloud registry; self-hosted installs verify them offline, check in daily with four fields, and fall back to Starter limits (never a lockout) after the grace period or on revocation.
- Platform admin: set a tenant's tier, issue/revoke self-hosted licenses, list organisation admins, recover an organisation with no active admin. CLI: `license-keygen`, `license-checkin`.

### Billing and tiers
- Stripe Checkout and Customer Portal (monthly/yearly, Stripe Tax for VAT), test mode only. The webhook verifies the signature, is idempotent and updates the tier; `past_due` keeps the tier while Stripe retries.
- Starter, Business and Enterprise with server-side feature gates (402 + `X-Required-Tier`) for SSO, audit export, SCIM, packs and custom packs, plus seat limits.
- New role `tenant_member`; the auditor is read-only (audit, evidence, packs). New permissions `tenant.packs.write`, `tenant.billing.manage`, `tenant.evidence.read`, `platform.licenses.write`.

### Console
- Policy packs page, Plan and billing page, Licenses page for operators.

### Migration
- `20261115_0009`, additive. Tenants on the old `community` plan behave as Starter.

## 0.6.0

Aligned with govagent 3.5.0 and hardened for production. Upgrade notes: `docs/upgrade.md`.

### Library alignment
- Requires `govagent[enterprise]>=3.5.0,<4` (verified with 3.5.0). Python 3.11 or newer.
- Tenant agents override `evaluate` and tool execution: the platform authorizes tool calls (tenant allow-list, policy allow-list, semantic alignment, per-transaction cap, fiscal and monthly ceilings, human approval for high-risk tools) and never runs tenant tool code. Unauthorized tools return status `blocked` (reason `UNAUTHORIZED TOOL`).
- Uses `aexecute`, `Policy` with `registry_alignment`/`oversight`, `persist_jsonl=False` (the library's JSONL audit file is disabled; audit goes to `audit_events`), PrivacyGuard flags, `selected_model`, float costs, `__version__`.
- New governed MCP decision point: `POST /tenant/v1/agents/{id}/mcp/authorize`.
- LLM providers: scripted, ollama, openai, azure_openai, anthropic (`PLATFORM_LLM_PROVIDER`).
- Evidence export includes `mapped_controls` with a "not a certification" disclaimer; Article 14 oversight is derived from stored approvals. The console shows them.
- Removed the workarounds for old library bugs (global-registry shadow tools, manual policy projection, post-hoc PII regexes).

### Security
- Production mode refuses weak or example secrets, local database passwords, stub OIDC, and insecure cookies.
- Sessions expire (8 h), are `SameSite=Strict`, and are re-checked against identity status on every request. Stub OIDC no longer lets a caller choose the subject outside local environments.
- Failed-login rate limiting, CSRF origin check, request-size limit, security headers (CSP, HSTS in production), API docs off in production.
- The API no longer needs the owner database URL.
- Next.js 16 / React 19 for the console; `npm audit` is clean.

### Operations
- `/healthz`, `/readyz` (database and schema revision), `/version`, optional token-protected `/metrics`, JSON logs with request ids, OpenTelemetry via the standard OTLP variables.
- Connection pool settings and statement timeout; migrations serialized by an advisory lock; additive migration `20261114_0008`.
- Image: non-root uid 10001, versioned tags, CPU torch, hash-locked dependencies (`requirements/`), baked models, healthcheck, graceful shutdown.
- `docker-compose.prod.yml`, a minimal Helm chart, `docs/deploy.md`, `SECURITY.md`.
- CI: backend (ruff, mypy, pytest including RLS and append-only tests, pip-audit), UI (lint, build, audit), Helm, image (compose smoke, Playwright, Trivy, SBOM); release workflow pushes the private image to GHCR; weekly audit workflow.
- SCIM Groups sync onto tenant roles (the 0.4.0 note that group writes are not implemented is out of date).

## 0.5.0

- Governance console served on the same origin as the API. Session cookies stay HttpOnly and SameSite=Lax.
- Operator and tenant read APIs for session, plans, global policies, audit, approvals, executions, members, roles, HITL assignments, and OIDC providers.
- Operators can provision the first tenant admin. Dedicated databases stay rejected.
- Container startup runs Alembic before the API. Optional `PLATFORM_BOOTSTRAP_EMAIL` creates the first operator without putting the password on argv.

## 0.4.0

- Standalone repository. Tests live in `tests/`. `govagent[enterprise]` is pinned to `>=3.0.3,<3.2.0` from PyPI.
- SCIM users on the existing identity and membership tables. Group writes are not implemented.
- Operator promotion of one tenant into a dedicated schema. Dedicated databases are refused.
- Retention purge archives old execution snapshots and does not delete audit or ledger rows.

Platform versions are independent of the `govagent` library on PyPI. This package is not published to PyPI.

## 0.3.0

- Request-local tool validation. Tenant tools are not inserted into the process-global registry.
- Plan quotas: `max_agents` and `monthly_tco_ceiling_usd`.
- Compliance export and CFO risk overview from stored snapshot and ledger rows.
- OpenTelemetry spans on evaluate and vote.
- OIDC start and callback for providers whose secret locator is `stub://`.
- Create rejects `dedicated_schema` and `dedicated_db`.
- Release image `platform/Dockerfile` pins `govagent[enterprise]==3.0.3`.
