# Upgrade guide

## 0.7.0 to 0.8.0

0.8.0 is a security release. **No migration**; `audit_events` and `fiscal_ledger_entries` are not
touched. Build or pull `govagent-platform:0.8.0`, roll the API, check `/readyz` and `/version`
(platform 0.8.0). The library pin is now `govagent>=3.5.1`.

### New optional settings (all off unless set)

| Variable | Default | Effect |
| --- | --- | --- |
| `PLATFORM_ORIGIN_SECRET` | empty (off) | Origin lock: requests without `X-Govagent-Origin` set to this value get 403, except `/healthz` and `/readyz`. 32+ characters in production. |
| `PLATFORM_TRUSTED_PROXY_HOPS` | `1` | Which `X-Forwarded-For` hop (from the right) is the client, when `PLATFORM_TRUST_PROXY_HEADERS` is on. `CF-Connecting-IP` is used only after the origin lock accepts a request. |
| `PLATFORM_BLOCKED_CIDRS` | empty | Comma-separated IPs/CIDRs refused with 403. |
| `PLATFORM_LOGIN_ACCOUNT_RATE_LIMIT` | `0` (off) | Failed sign-ins per account across all addresses before 429. Use a value well above `PLATFORM_LOGIN_RATE_LIMIT`, for example 30. |

`docker-compose.prod.yml` and the Helm chart now pass these through (Helm reads
`PLATFORM_ORIGIN_SECRET` from `existingSecret`; the others go in `env` or `extraEnv`).

### Behavior changes you must plan for

| Area | 0.7.0 | 0.8.0 |
| --- | --- | --- |
| `PLATFORM_ENVIRONMENT` | `prod`, `prd`, `live`, `release` silently ran with development defaults | Refused at startup. Use `production`. |
| Bootstrap operator | Local example password also accepted when `PLATFORM_ENVIRONMENT` was unset or misspelled | Accepted only when `PLATFORM_ENVIRONMENT` is explicitly `local`, `test`, `development` or `dev`. |
| Production URLs | http allowed | `PLATFORM_PUBLIC_BASE_URL` (with Stripe), `PLATFORM_LICENSE_SERVER_URL` and OIDC issuers must be https. |
| Membership / SCIM enrolment | A tenant admin could enrol another organisation's identity | Only identities the tenant created or already has a membership for. Shared system-role membership via SCIM needs `tenant.roles.write`. |
| `GET /platform/v1/session/oidc/providers` | Returned tenant and client ids | Returns neither. |
| Evaluate tasks | Unbounded | Capped at 50,000 characters. |
| Access logs / failed sign-ins | No client address | Include client address, path and user agent. |

## 0.6.0 to 0.7.0

0.7.0 adds EU AI Act policy packs, signed licenses (cloud or self-hosted), Stripe billing, tiers and the
member role. One additive migration, `20261115_0009`: new tables (`licenses`, `billing_events`,
`tenant_policy_packs`, `custom_policy_packs`, `install_license`), the `starter`/`business`/`enterprise` plans,
the `tenant_member` role and new permissions. `audit_events` and `fiscal_ledger_entries` are not touched.
Design: `docs/design/licensing-billing-policies.md`.

### Behavior changes you must plan for

| Area | 0.6.0 | 0.7.0 |
| --- | --- | --- |
| Feature access | Everything available to every tenant | Gated by tier. The old `community` plan behaves as **Starter**: no SSO provider creation, no audit/evidence export, no SCIM, 5 seats, only the Art. 5 pack. Gated calls return **402** with `X-Required-Tier`. |
| Keeping what you had | n/a | Before upgrading, move tenants that use SSO, SCIM or exports to a higher plan (Platform, Plans, or `POST /platform/v1/tenants/{id}/tier`). Nothing is deleted; existing OIDC providers and SCIM data stay. |
| Seats | Unlimited | Active memberships count; at the limit, new members and SCIM users get 402. |
| Retention and quotas | `community` plan | Unchanged for `community`; the new plans carry their own retention and ceilings. |
| Evidence export | Mapped controls | Adds `policy_packs` and `export_sha256`. |
| Evaluate response | as 0.6.0 | Adds `ai_disclosure` when the Transparency pack is on; blocked runs from a pack have `block_reason` starting `PACK:<id>:`. |
| Provisioning the first org admin | Refused if an admin ever existed | Refused only while an active admin exists, so a locked-out organisation can be recovered. |

### New settings

`PLATFORM_DEPLOYMENT`, `PLATFORM_LICENSE_SIGNING_KEY`, `PLATFORM_LICENSE_PUBLIC_KEYS`, `PLATFORM_LICENSE_KEY`,
`PLATFORM_LICENSE_SERVER_URL`, `PLATFORM_LICENSE_GRACE_DAYS`, `PLATFORM_LICENSE_CHECKIN_HOURS`,
`STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_<TIER>_<MONTH|YEAR>`, `PLATFORM_PUBLIC_BASE_URL`.
All optional; without them the platform behaves as a single deployment with no billing. See docs/deploy.md.

### Steps

1. Back up the database and decide each tenant's tier (see above).
2. Build or pull `govagent-platform:0.7.0`; run the migrate job; roll the API.
3. Check `/readyz`, `/version` (platform 0.7.0) and the Plan and billing page.
4. To sell plans: generate the license key pair (`cli license-keygen`), commit the public key to
   `govagent_platform/licensing/public_keys.json`, set the Stripe test variables and add the webhook endpoint.

### Rollback

The migration is additive and harmless to 0.6.0. Redeploy the 0.6.0 image; the new tables are ignored.

## 0.5.0 to 0.6.0

0.6.0 aligns the platform with govagent 3.5.0 and hardens it for production. The database changes
are one additive migration (`20261114_0008`, a read grant for the readiness probe); no audit or
ledger data is touched. Take a backup, run the migration job, then roll the API.

### Behavior changes

| Area | 0.5.0 | 0.6.0 |
| --- | --- | --- |
| Library, Python | `govagent[enterprise]>=3.0.3,<3.2.0`, Python 3.10+ | `govagent[enterprise]>=3.5.0,<4` (3.5.0 verified), Python 3.11+ |
| Tool authorization | Depended on a global-registry shadow tool | The platform enforces the tenant allow-list and registered tools itself. A call to a tool that is not authorized returns status **`blocked`** with reason `UNAUTHORIZED TOOL` (previously `denied` or an exception). Update clients that match on `denied`. |
| High-risk tools | Approval via HITL | Unchanged flow, now raised from `evaluate`, and evidence exports derive Article 14 oversight from stored approvals. |
| `execute` | Did not call tools | The library now really calls registered tools. The platform overrides tool execution so the control plane authorizes the call and never runs tenant tool code. |
| Audit | Library JSONL file as a side effect | Disabled (`GOVAGENT_DISABLE_AUDIT_LOG=1`). Everything goes to `audit_events`. Remove any volume or log shipping that relied on `logs/audit_trail.jsonl`. |
| Evaluate response | `status`, output | Adds `selected_model`, `total_tokens`, `cost_usd` (float), `guards_evaluated`, `block_reason`. If the runtime cannot run, the API fails closed with 503. |
| PII | Heuristic | Uses the library PrivacyGuard flags (`contains_pii`, `last_execution_had_pii`). |
| Evidence export | Controls only | Adds `mapped_controls` with the library compliance mapping and the text "mapped evidence is not a certification". |
| LLM providers | scripted, ollama | Also `openai`, `azure_openai`, `anthropic` (set `PLATFORM_LLM_PROVIDER`). |
| MCP | none | `POST /tenant/v1/agents/{id}/mcp/authorize`: a policy decision point built on `GovernedMCPGateway`. It returns `authorized` with the redacted arguments to forward, or a block or pending approval. The platform never calls the MCP server. |
| Sessions | Signed cookie with no expiry, SameSite=Lax | Signed, expiring (8 h), `SameSite=Strict`, identity status checked on every request. Everyone is signed out once at upgrade. |
| Stub OIDC (`stub://`) | Always on | Only when `PLATFORM_ALLOW_STUB_OIDC` is true, which defaults to false in production and refuses to start if enabled there. |
| API docs | Always on | Off in production (`PLATFORM_ENABLE_DOCS`). |
| Startup validation | Minimal | In production: session secret 32+ chars and not an example, DB passwords not local defaults, bootstrap password 12+ chars, secure cookies. |
| `PLATFORM_DATABASE_URL` | Required by the API | Optional for the API (migrations only), so the API never needs the owner credentials. |
| Image | Root, `latest`-style tags, CUDA torch | uid 10001, versioned tags, CPU torch, hash-locked dependencies, baked models (`HF_HUB_OFFLINE=1`), healthcheck. The writable data directory is `/var/lib/govagent-platform`. |
| Ports (compose) | all interfaces | Published on 127.0.0.1 only. |

### New settings

`PLATFORM_ALLOWED_ORIGINS`, `PLATFORM_TRUST_PROXY_HEADERS`, `PLATFORM_SESSION_TTL_SECONDS`,
`PLATFORM_LOGIN_RATE_LIMIT`, `PLATFORM_LOGIN_RATE_WINDOW_SECONDS`, `PLATFORM_MAX_BODY_BYTES`,
`PLATFORM_DB_*`, `PLATFORM_ENABLE_DOCS`, `PLATFORM_ALLOW_STUB_OIDC`, `PLATFORM_COOKIE_SECURE`,
`PLATFORM_LOG_LEVEL`, `PLATFORM_LOG_FORMAT`, `PLATFORM_METRICS_*`, `PLATFORM_WORKERS`,
`PLATFORM_SHUTDOWN_TIMEOUT`, `PLATFORM_RUN_MIGRATIONS`, `PLATFORM_LLM_MODEL`. Defaults are in
`govagent_platform/config.py`; see docs/deploy.md.

### Steps

1. Back up the database.
2. Build or pull `govagent-platform:0.6.0`.
3. Run the migrate job (`entrypoint.sh migrate`) with the owner URL.
4. Roll the API with `PLATFORM_RUN_MIGRATIONS=false` and only the app-role URL.
5. Check `/readyz`, `/version` (platform 0.6.0, govagent 3.5.0) and sign in.
6. Re-run evaluations used by integrations and update any check for status `denied` to `blocked`.

### Rollback

The 0.6.0 migration is additive and harmless to 0.5.0. Redeploy the 0.5.0 image and, if needed,
restore the backup. 0.5.0 does not understand the new session cookie format; users sign in again.

## Library alignment (govagent 3.5.0)

The platform's own workarounds for old library defects were removed (global-registry shadow tools,
manual policy projection, post-hoc PII regexes, ledger monkeypatching). What it now relies on:
`ExecutiveAgent.aexecute`, `Policy` with `registry_alignment` / `oversight`, `TelemetryManager`
with `persist_jsonl=False`, `CircuitBreaker.check_transaction_limit`, `check_semantic_alignment`,
PrivacyGuard flags, `selected_model`, `__version__`, `GovernedMCPGateway`, the OpenAI, Azure and
Anthropic clients and `govagent.compliance`. The `govagent` pin is `>=3.5.0,<4`; bump the lock with
`poetry lock` and regenerate the image requirements with `python scripts/export_requirements.py`.
