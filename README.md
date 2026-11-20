# govagent-platform

Private enterprise control plane for tenants, identity, policy, runtime evaluation, and audit. It is not the `govagent` library on PyPI, and this package is not published there.

The console and the API share one origin. The session cookie is `HttpOnly` and `SameSite=Strict` (`Secure` in production), expires after 8 hours by default. Nothing in the browser stores a bearer token.

## Quickstart

Docker Compose starts Postgres, applies migrations, creates a local operator if one does not exist, and serves the console.

```bash
docker compose up --build
```

- Console: http://127.0.0.1:8070/
- API docs: http://127.0.0.1:8070/docs

Local compose credentials, for a laptop only:

| | |
| --- | --- |
| Operator | `operator@localhost` / `operator-local-only` |
| Database | `postgres` / `postgres` on host port **54329** |
| App role | `govagent_app` / `govagent_app_local` |

Change `PLATFORM_BOOTSTRAP_PASSWORD` and `PLATFORM_SESSION_SECRET` before any shared deployment. Omit the bootstrap variables when an operator already exists; startup will not create a second one and will not put the password on the process argv.

From the console, create a tenant, provision its first admin, activate a global floor, then sign in as that admin.

## Local development

Terminal one, API:

```bash
docker compose up postgres -d
export PLATFORM_DATABASE_URL=postgresql+psycopg://postgres:postgres@127.0.0.1:54329/govagent_platform
export PLATFORM_APP_DATABASE_URL=postgresql+psycopg://govagent_app:govagent_app_local@127.0.0.1:54329/govagent_platform
export PLATFORM_SESSION_SECRET=replace-with-a-long-random-string
export PLATFORM_ENVIRONMENT=local
export PLATFORM_LLM_PROVIDER=scripted
poetry install --with dev
poetry run alembic -c alembic.ini upgrade head
poetry run python -m govagent_platform.cli bootstrap-operator --email you@example.com
poetry run uvicorn govagent_platform.api.main:create_app --factory --host 127.0.0.1 --port 8070
```

The bootstrap command reads the password from the terminal. It refuses a second operator and it refuses a password argument.

Terminal two, console. Next.js proxies `/platform/v1` and `/tenant/v1` to the API, so the cookie stays on port 3000.

```bash
cd ui
npm ci
npm run dev
```

Open http://127.0.0.1:3000/. To serve a production UI build from the API instead, `NEXT_OUTPUT=export npm run build` and set `PLATFORM_UI_DIR` to `ui/out`.

`PLATFORM_LLM_PROVIDER` defaults to `scripted`. `ollama` uses `OllamaClient` (`OLLAMA_BASE_URL`, `OLLAMA_MODEL`). Constructing an agent loads Presidio (`en_core_web_lg`) and the `govagent[enterprise]` sentence-transformer extra.

## What the console covers

Operators list and create tenants, provision the first `tenant_admin`, assign plans, promote `dedicated_schema` (with confirmation), suspend tenants, author the global floor, purge expired snapshots, and read operator audit events.

Tenant members draft and activate policy, register tools and agents, evaluate tasks, vote on HITL approvals, manage memberships, roles, voter weights, OIDC, and SCIM, and open the CFO overview, compliance dossier, audit log, and sinks.

SCIM Users and Groups are served under `/tenant/v1/scim/v2`; groups sync onto tenant roles. Tenants share one database; `dedicated_schema` is the isolation upgrade and `dedicated_db` remains `422 dedicated_db_not_available`. Audit events and fiscal ledger rows are append-only for `govagent_app`.

## Packs, tiers and billing

Tenant admins switch EU AI Act policy packs on per organisation (Policy packs page) and see the evidence each
one collects; packs and evidence support your compliance work and are not a certification. Features are gated by
tier (Starter, Business, Enterprise). Cloud tenants pay through Stripe Checkout (test mode only) and operators can
set tiers by hand. The same image runs self-hosted with a signed license that is verified offline and checked in
once a day with four fields. See [docs/design/licensing-billing-policies.md](docs/design/licensing-billing-policies.md)
and the licensing variables in [docs/deploy.md](docs/deploy.md).

## Production

See [docs/deploy.md](docs/deploy.md) (configuration, migrations, probes, backups), [docs/upgrade.md](docs/upgrade.md), [SECURITY.md](SECURITY.md), `docker-compose.prod.yml` and `deploy/helm/govagent-platform`. In `PLATFORM_ENVIRONMENT=production` the API refuses weak or example secrets. Smoke-test a running stack with `scripts/smoke.sh`.

Current version: **0.8.0** (private image `ghcr.io/thekakodkar/govagent-platform:0.8.0`, built by the `Release image` workflow on a `v*` tag; never published to PyPI). Requires `govagent>=3.5.1`.

### Abuse hardening (0.8.0, all opt-in)

| Variable | Default | What it does |
| --- | --- | --- |
| `PLATFORM_ORIGIN_SECRET` | off | Origin lock. Have your CDN (for example a Cloudflare *Modify Request Header* transform rule) add `X-Govagent-Origin: <secret>`; direct hits on the origin get 403. `/healthz` and `/readyz` stay open. |
| `PLATFORM_TRUST_PROXY_HEADERS` / `PLATFORM_TRUSTED_PROXY_HOPS` | `false` / `1` | Take the client address from the trusted `X-Forwarded-For` hop. `CF-Connecting-IP` is used only after the origin lock accepts the request. |
| `PLATFORM_BLOCKED_CIDRS` | empty | Comma-separated IPs or CIDRs refused with 403. |
| `PLATFORM_LOGIN_ACCOUNT_RATE_LIMIT` | `0` (off) | Failed sign-ins per account across all addresses before 429 (for example 30). |

Failed sign-ins and access logs record client address, path and user agent. Step-by-step Cloudflare setup: [docs/deploy.md](docs/deploy.md#6-tls-and-proxy). Upgrade notes: [docs/upgrade.md](docs/upgrade.md).

## Tests

```bash
export PLATFORM_DATABASE_URL=postgresql+psycopg://postgres:postgres@127.0.0.1:54329/govagent_platform
export PLATFORM_TEST_DATABASE_URL=postgresql+psycopg://govagent_app:govagent_app_local@127.0.0.1:54329/govagent_platform
export PLATFORM_APP_DATABASE_URL="$PLATFORM_TEST_DATABASE_URL"
export PLATFORM_SESSION_SECRET=test-session-secret
export PLATFORM_LLM_PROVIDER=scripted
poetry run pytest tests -v --tb=short
poetry run ruff check govagent_platform tests migrations && poetry run mypy
cd ui && npm run lint && npm run build
```

Point `PLATFORM_TEST_DATABASE_URL` at `govagent_app`, not a superuser. The suite is skipped unless that variable is set.

## Architecture

Alembic connects as the superuser in `PLATFORM_DATABASE_URL` and creates `govagent_owner` and `govagent_app` (`LOGIN`, `NOBYPASSRLS`, not superuser). The API and tests connect as `govagent_app`. Override `PLATFORM_OWNER_PASSWORD` and `PLATFORM_APP_PASSWORD` before the first migration when the local defaults are not acceptable.

The image installs `govagent[enterprise]>=3.5.1,<4` from PyPI, pinned and hash-checked through `poetry.lock` (`python scripts/export_requirements.py` regenerates `requirements/`). This repository does not upload `govagent-platform` to PyPI.

The public library is [GovAgent](https://github.com/thekakodkar/GovAgent).

## Security notes

- Login sets `app.actor_scope=authenticate` only long enough to read memberships. That scope is not a cookie value and its policies do not allow writes.
- Platform sessions can read `audit_events` whose `tenant_id` is null. Reading another tenant's payload tables still requires `app.platform_break_glass=on`.
- `tenants`, `plans`, and `global_policies` have row-level security forced on.
- OIDC client secrets are stored only as `stub://`, `secret://`, or `vault://` locators.
- Votes are `POST /tenant/v1/approvals/{id}/votes` with `{"decision": "APPROVED"}` or `REJECTED`. The caller's HITL role must be one of `HITLManager.voter_weights`.
