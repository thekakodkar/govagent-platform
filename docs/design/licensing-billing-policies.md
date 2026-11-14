# Design: policy packs, licensing, billing, tiers and roles

Status: accepted for 0.7.0. Principle: **the smallest thing that works**. Everything reuses what the
platform already has (plans, RLS, audit, evidence export, OIDC, SCIM); nothing new is a service.

The platform aids a customer's compliance work. It does not certify compliance, and nothing here is
legal advice. Every export and screen that mentions a regulation carries that disclaimer.

## 1. EU AI Act policy packs

A **pack** is one small YAML file in `govagent_platform/packs/` (versioned in the repo, shipped in the image):

```yaml
id: prohibited-practices          # stable id
version: 1
title: Prohibited practices (EU AI Act Art. 5)
tier: starter                     # lowest tier that may enable it
controls: [EU-AI-ACT-ART-5]       # ids from govagent controls.yaml, or platform ids (below)
rules:                            # deterministic checks the platform runs; all optional
  block_phrases: [...]            # task text is refused if it asks for a prohibited practice
  require_approval_for_risk: high # high-risk tools always need human approval
  require_privacy_redaction: true # PII redaction must have run (PrivacyGuard)
  disclosure: "..."               # AI-interaction notice attached to every response
  record_model: true              # selected model is recorded for the run
evidence: [blocked_by_pack, approvals, redactions, models_used, disclosures, trace_count]
residual_gaps: [...]              # what the pack does NOT cover, shown to the customer
```

Packs: **prohibited practices** (Art. 5), **high-risk controls** (Art. 9, 12, 14: risk management,
logging, human oversight), **transparency** (Art. 50), **GPAI obligations** (model inventory and
documentation evidence), **GDPR overlay** (redaction, retention, PII event counts).

* **One click.** `POST /tenant/v1/packs/{id}/enable` and `/disable`. A tenant row per enabled pack
  (`tenant_policy_packs`, RLS like every tenant table). No pack changes the tenant's own policy document.
* **Enforcement.** At evaluate time the runtime merges the enabled packs' `rules` over the policy. Packs can
  only **tighten**: more approvals, more redaction, refused phrases. The existing floor check is unchanged.
  A refusal is status `blocked`, reason `PACK:<id>`, and is stored like any other block.
* **Controls mapping.** `controls` reference `govagent/compliance/controls.yaml` where an entry exists
  (EU-AI-ACT-ART-9, -12, -14). The library has no entry for Art. 5, 50, GPAI or GDPR, so those use
  platform-defined ids (`EU-AI-ACT-ART-5`, `-ART-50`, `EU-AI-ACT-GPAI`, `GDPR-OVERLAY`) marked
  `source: platform` in the export. Proposal: contribute them upstream.
* **Evidence is automatic.** The dossier gets a `policy_packs` section: for every enabled pack its version,
  enabled date, controls, `residual_gaps`, and counts since the pack was enabled, computed from rows that already exist
  (`execution_snapshots`, `approval_requests`, `audit_events`). Nothing is collected twice.
* Enterprise tenants may add **custom packs** (same schema, stored per tenant in `custom_policy_packs`).

## 2. Hybrid install and licenses

One image, two modes: `PLATFORM_DEPLOYMENT=cloud` (default) or `self_hosted`.

**License = compact JWS signed with Ed25519** (`alg: EdDSA`). Claims: `sub` (license id), `org`, `tier`,
`seats`, `exp`, `iat`, `kind` (`cloud` | `self_hosted`). The signing key lives only in the cloud registry
(`PLATFORM_LICENSE_SIGNING_KEY`). The matching **public key ships in the image**
(`govagent_platform/licensing/public_keys.json`, or `PLATFORM_LICENSE_PUBLIC_KEYS`) so verification is offline.

Licenses always originate in the cloud registry: the platform admin (or the Stripe webhook) writes a row in
`licenses` and the registry signs a token. Self-hosted installs hold the token in `PLATFORM_LICENSE_KEY` (or
`PUT /platform/v1/install-license`) and never mint one.

**Check-in.** A self-hosted install posts once a day (and via `cli license-checkin`) to
`PLATFORM_LICENSE_SERVER_URL/license/v1/checkin` with exactly: `license_id`, `install_id` (random),
`platform_version`, `seats_used`. **No customer AI data, prompts, tenants, users or audit rows leave the
install.** The registry answers with a refreshed token (new `exp`) or `revoked`.

**Effective tier** is a pure function `evaluate_license(claims, state, now)`:

| Situation | Result |
| --- | --- |
| signature valid, not expired, last successful check-in within 24 h + grace | licensed tier |
| check-in failing for longer than `PLATFORM_LICENSE_GRACE_DAYS` (default 14) or `exp` passed + grace | **Starter limits** (never a lockout; audit access always works) |
| registry says revoked / subscription canceled | Starter limits immediately |
| no token on a self-hosted install | Starter limits |

Cloud tenants have no token to manage: their `licenses` row (tier, seats, status, period end) is the license.

## 3. Stripe billing (test mode only)

* `POST /tenant/v1/billing/checkout` `{tier, interval: month|year}` creates a Stripe Checkout Session
  (`mode=subscription`, `automatic_tax` on, tax id and billing address collected) and returns its URL.
  `POST /tenant/v1/billing/portal` returns a Customer Portal URL. Only the org admin of that tenant may call them.
* Price ids come from env (`STRIPE_PRICE_<TIER>_<INTERVAL>`), keys from `STRIPE_SECRET_KEY` and
  `STRIPE_WEBHOOK_SECRET`. A key that is not `sk_test_…` / `rk_test_…` is refused at startup. Keys are never
  logged or stored.
* `POST /billing/v1/stripe/webhook`: no session, **signature verified** (`Stripe-Signature`, HMAC-SHA256, 5 min
  tolerance, constant-time compare), **idempotent** (`billing_events.event_id` primary key; a replay is a 200
  no-op). It handles `checkout.session.completed`, `customer.subscription.created|updated|deleted` and
  `invoice.payment_failed`, then updates the tenant's `licenses` row and plan, and writes an audit event.
* Plain `httpx` calls and a 30-line signature check instead of the Stripe SDK: one fewer dependency, easy to mock.
  Tests use a fake transport; no network.
* VAT: Stripe Tax computes it on the Checkout Session. The platform stores no tax data.

## 4. Tiers and feature gates

Tiers live in code (`licensing/tiers.py`) and map to the existing `plans` rows (`starter`, `business`,
`enterprise`; the old `community` plan behaves as Starter). A feature gate is one dependency,
`require_feature("scim")`, returning `402` with a message and an `X-Required-Tier` header naming the tier that unlocks it.

| | Starter | Business | Enterprise |
| --- | --- | --- | --- |
| Core policies, floor, agents, approvals, evidence view | yes | yes | yes |
| Packs | Art. 5 prohibited practices | all EU AI Act packs | all + custom packs |
| Seats (active memberships) | 5 | 50 | per license |
| SSO (OIDC) | no | yes | yes |
| Audit and evidence export | no | yes | yes |
| SCIM | no | no | yes |
| Self-hosted install | no | no | yes |
| Priority support | no | no | yes |

Effective tier = min(tenant plan, license row, install license cap). A tenant whose subscription is `active`,
`trialing` or `past_due` keeps its tier (Stripe retries the card and sends a cancellation event if it gives up).
A `canceled`, `revoked` or expired license falls back to Starter limits; data is never deleted. Downgrades
keep enabled-pack rows but stop enforcing packs the new tier does not include.

## 5. Roles

Four roles, mapped onto what exists (system roles and permissions, SCIM groups keep syncing onto tenant roles):

| Product role | System role | Scope | Can |
| --- | --- | --- | --- |
| Platform admin | `operator` | platform | tenants, org admins, licenses, billing overview |
| Org admin | `tenant_admin` | tenant | users, policies, packs, billing for their tenant, reports |
| Member | `tenant_member` (new) | tenant | evaluate, vote when assigned a HITL role |
| Auditor | `tenant_auditor` | tenant | read-only: audit, evidence, packs, policies |

The platform admin manages tenants and tiers (`/platform/v1/tenants/{id}/tier`), self-hosted licenses
(`/platform/v1/licenses/...`) and lists each organisation's admins. The first org admin is provisioned by the
platform; it can also be re-provisioned when no admin is able to sign in. After that org admins grant roles themselves.

New permissions are additive migrations: `tenant.packs.write`, `tenant.billing.manage`,
`tenant.evidence.read`, `platform.licenses.write`.

## 6. Data and migrations (one additive migration, `0009`)

`licenses` (cloud rows carry `tenant_id`, self-hosted rows do not), `billing_events` (idempotency),
`tenant_policy_packs`, `custom_policy_packs`, `install_license` (one row on self-hosted installs), the
`starter`/`business`/`enterprise` plans, the `tenant_member` role and the permissions above.
Nothing touches `audit_events` or `fiscal_ledger_entries`. Isolation stays shared database, dedicated schemas.
New tenant tables get the same forced RLS policy as the others; tests prove tenant A cannot read or write
tenant B's packs, licenses or custom packs.

## 7. Out of scope (proposals)

Live-mode Stripe, usage-based billing, per-seat metering from Stripe quantities, invoices in the console,
license revocation lists distributed to air-gapped installs, upstreaming the new controls into govagent.
