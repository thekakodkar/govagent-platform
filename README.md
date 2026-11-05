# govagent-platform

Private enterprise control plane for tenants, identity, policy, runtime evaluation, and audit. It is not the `govagent` library on PyPI, and this package is not published there.

The console and the API share one origin. The session cookie is `HttpOnly` and `SameSite=Lax` (`Secure` when `PLATFORM_ENVIRONMENT=production`). Nothing in the browser stores a bearer token.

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

`dedicated_db` remains `422 dedicated_db_not_available`. Audit events and fiscal ledger rows are append-only for `govagent_app`.

## Tests

```bash
export PLATFORM_DATABASE_URL=postgresql+psycopg://postgres:postgres@127.0.0.1:54329/govagent_platform
export PLATFORM_TEST_DATABASE_URL=postgresql+psycopg://govagent_app:govagent_app_local@127.0.0.1:54329/govagent_platform
export PLATFORM_APP_DATABASE_URL="$PLATFORM_TEST_DATABASE_URL"
export PLATFORM_SESSION_SECRET=test-session-secret
export PLATFORM_LLM_PROVIDER=scripted
poetry run pytest tests -v --tb=short
```

Point `PLATFORM_TEST_DATABASE_URL` at `govagent_app`, not a superuser. The suite is skipped unless that variable is set.

## Architecture

Alembic connects as the superuser in `PLATFORM_DATABASE_URL` and creates `govagent_owner` and `govagent_app` (`LOGIN`, `NOBYPASSRLS`, not superuser). The API and tests connect as `govagent_app`. Override `PLATFORM_OWNER_PASSWORD` and `PLATFORM_APP_PASSWORD` before the first migration when the local defaults are not acceptable.

The image installs `govagent[enterprise]>=3.0.3,<3.2.0` from PyPI. This repository does not upload `govagent-platform` to PyPI.

The public library is [GovAgent](https://github.com/thekakodkar/GovAgent).

## Security notes

- Login sets `app.actor_scope=authenticate` only long enough to read memberships. That scope is not a cookie value and its policies do not allow writes.
- Platform sessions can read `audit_events` whose `tenant_id` is null. Reading another tenant's payload tables still requires `app.platform_break_glass=on`.
- `tenants`, `plans`, and `global_policies` have row-level security forced on.
- OIDC client secrets are stored only as `stub://`, `secret://`, or `vault://` locators.
- Votes are `POST /tenant/v1/approvals/{id}/votes` with `{"decision": "APPROVED"}` or `REJECTED`. The caller's HITL role must be one of `HITLManager.voter_weights`.
