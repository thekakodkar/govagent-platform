# govagent-platform changelog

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
