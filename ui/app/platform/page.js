"use client";

import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../../lib/api";
import { Badge, Banner, DataTable, Field, Modal, useToasts } from "../../components/ui";

export default function TenantsPage() {
  const { push, node } = useToasts();
  const [tenants, setTenants] = useState([]);
  const [plans, setPlans] = useState([]);
  const [error, setError] = useState("");
  const [slug, setSlug] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [region, setRegion] = useState("local");
  const [planId, setPlanId] = useState("");
  const [dialog, setDialog] = useState(null);

  const load = useCallback(async () => {
    const [tenantRows, planRows] = await Promise.all([
      api("/platform/v1/tenants"),
      api("/platform/v1/plans"),
    ]);
    setTenants(tenantRows);
    setPlans(planRows);
    if (!planId && planRows[0]) setPlanId(planRows[0].id);
  }, [planId]);

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, [load]);

  async function createTenant(event) {
    event.preventDefault();
    setError("");
    try {
      await api("/platform/v1/tenants", {
        method: "POST",
        body: JSON.stringify({ slug, display_name: displayName, region, plan_id: planId || null }),
      });
      setSlug("");
      setDisplayName("");
      push("Tenant created");
      await load();
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Could not create tenant");
    }
  }

  async function suspend(tenant) {
    await api(`/platform/v1/tenants/${tenant.id}/suspend`, { method: "POST" });
    push(`${tenant.slug} suspended`);
    setDialog(null);
    await load();
  }

  async function promote(tenant) {
    await api(`/platform/v1/tenants/${tenant.id}/isolation`, {
      method: "POST",
      body: JSON.stringify({ isolation_tier: "dedicated_schema" }),
    });
    push(`${tenant.slug} promoted to a dedicated schema`);
    setDialog(null);
    await load();
  }

  async function assignPlan(tenant, nextPlan) {
    await api(`/platform/v1/tenants/${tenant.id}/plan`, {
      method: "PUT",
      body: JSON.stringify({ plan_id: nextPlan }),
    });
    push("Plan updated");
    await load();
  }

  async function provision(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    try {
      await api(`/platform/v1/tenants/${dialog.tenant.id}/admins`, {
        method: "POST",
        body: JSON.stringify({
          email: form.get("email"),
          display_name: form.get("display_name"),
          password: form.get("password"),
        }),
      });
      push("Initial tenant admin provisioned");
      setDialog(null);
    } catch (exc) {
      setError(exc.message);
    }
  }

  return (
    <>
      <div>
        <h1 className="page-title">Tenants</h1>
        <p className="lede">Create a tenant on the shared database, give it a first admin, then change plan or isolation only with an explicit confirmation.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="card">
        <h2>New tenant</h2>
        <form onSubmit={createTenant} className="form-grid">
          <Field label="Slug">
            <input data-testid="tenant-slug" value={slug} onChange={(event) => setSlug(event.target.value)} pattern="[a-z][a-z0-9-]{1,62}" required />
          </Field>
          <Field label="Display name">
            <input data-testid="tenant-name" value={displayName} onChange={(event) => setDisplayName(event.target.value)} required />
          </Field>
          <Field label="Region">
            <input value={region} onChange={(event) => setRegion(event.target.value)} />
          </Field>
          <Field label="Plan">
            <select value={planId} onChange={(event) => setPlanId(event.target.value)}>
              {plans.map((plan) => <option key={plan.id} value={plan.id}>{plan.code}</option>)}
            </select>
          </Field>
          <button className="btn" data-testid="tenant-create" type="submit">Create tenant</button>
        </form>
      </section>
      <section className="card">
        <DataTable
          empty="No tenants yet."
          rows={tenants}
          columns={[
            { key: "slug", label: "Slug", render: (row) => <span className="mono">{row.slug}</span> },
            { key: "display_name", label: "Name" },
            { key: "status", label: "Status", render: (row) => <Badge value={row.status} /> },
            { key: "plan", label: "Plan", render: (row) => row.plan?.code || "—" },
            { key: "region", label: "Region" },
            { key: "isolation_tier", label: "Isolation", render: (row) => <Badge value={row.isolation_tier} /> },
            { key: "schema_name", label: "Schema", render: (row) => row.schema_name || "public" },
            {
              key: "actions",
              label: "Actions",
              render: (row) => (
                <div className="row-actions">
                  <button className="btn-secondary" type="button" data-testid={`admin-${row.slug}`} onClick={() => setDialog({ kind: "admin", tenant: row })}>First admin</button>
                  <select aria-label={`Plan for ${row.slug}`} defaultValue={row.plan?.id || ""} onChange={(event) => assignPlan(row, event.target.value).catch((exc) => setError(exc.message))}>
                    {plans.map((plan) => <option key={plan.id} value={plan.id}>{plan.code}</option>)}
                  </select>
                  {row.isolation_tier === "shared" ? (
                    <button className="btn-secondary" type="button" onClick={() => setDialog({ kind: "promote", tenant: row })}>Dedicated schema</button>
                  ) : null}
                  {row.status === "active" ? (
                    <button className="btn-danger" type="button" onClick={() => setDialog({ kind: "suspend", tenant: row })}>Suspend</button>
                  ) : null}
                </div>
              ),
            },
          ]}
        />
      </section>
      {dialog?.kind === "admin" ? (
        <Modal title={`First admin for ${dialog.tenant.slug}`} onClose={() => setDialog(null)}>
          <form onSubmit={provision}>
            <Field label="Email"><input data-testid="admin-email" name="email" type="email" required /></Field>
            <Field label="Display name"><input data-testid="admin-display" name="display_name" required /></Field>
            <Field label="Password"><input data-testid="admin-password" name="password" type="password" minLength={8} required /></Field>
            <div className="button-row">
              <button className="btn" data-testid="admin-submit" type="submit">Provision admin</button>
              <button className="btn-secondary" type="button" onClick={() => setDialog(null)}>Cancel</button>
            </div>
          </form>
        </Modal>
      ) : null}
      {dialog?.kind === "suspend" ? (
        <Modal title={`Suspend ${dialog.tenant.slug}`} onClose={() => setDialog(null)}>
          <p>Suspended tenants cannot sign in. This does not delete audit or ledger rows.</p>
          <div className="button-row">
            <button className="btn-danger" type="button" onClick={() => suspend(dialog.tenant).catch((exc) => setError(exc.message))}>Suspend tenant</button>
            <button className="btn-secondary" type="button" onClick={() => setDialog(null)}>Cancel</button>
          </div>
        </Modal>
      ) : null}
      {dialog?.kind === "promote" ? (
        <Modal title={`Promote ${dialog.tenant.slug}`} onClose={() => setDialog(null)}>
          <p>This copies cost centers into a dedicated schema. Dedicated databases stay unavailable.</p>
          <div className="button-row">
            <button className="btn" type="button" onClick={() => promote(dialog.tenant).catch((exc) => setError(exc.message))}>Promote to dedicated schema</button>
            <button className="btn-secondary" type="button" onClick={() => setDialog(null)}>Cancel</button>
          </div>
        </Modal>
      ) : null}
      {node()}
    </>
  );
}
