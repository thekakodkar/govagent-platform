"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "../../../lib/api";
import { Badge, Banner, DataTable, Field, useToasts } from "../../../components/ui";

export default function LicensesPage() {
  const { push, node } = useToasts();
  const [licenses, setLicenses] = useState([]);
  const [tenants, setTenants] = useState([]);
  const [install, setInstall] = useState(null);
  const [admins, setAdmins] = useState(null);
  const [issued, setIssued] = useState(null);
  const [error, setError] = useState("");
  const [tenantId, setTenantId] = useState("");

  const load = useCallback(async () => {
    const [rows, tenantRows, installRow] = await Promise.all([
      api("/platform/v1/licenses"),
      api("/platform/v1/tenants"),
      api("/platform/v1/install-license"),
    ]);
    setLicenses(rows);
    setTenants(tenantRows);
    setInstall(installRow);
    setTenantId((current) => current || tenantRows[0]?.id || "");
  }, []);

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, [load]);

  async function run(action, message) {
    setError("");
    try {
      const result = await action();
      if (message) push(message);
      await load();
      return result;
    } catch (exc) {
      setError(exc.message);
      return null;
    }
  }

  function setTier(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const days = form.get("days");
    const seats = form.get("seats");
    return run(
      () => api(`/platform/v1/tenants/${form.get("tenant")}/tier`, {
        method: "POST",
        body: JSON.stringify({
          tier: form.get("tier"),
          status: form.get("status"),
          seats: seats ? Number(seats) : null,
          days: days ? Number(days) : null,
        }),
      }),
      "Tier updated",
    );
  }

  async function issue(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const result = await run(
      () => api("/platform/v1/licenses/self-hosted", {
        method: "POST",
        body: JSON.stringify({ org_name: form.get("org"), seats: form.get("seats") ? Number(form.get("seats")) : null, days: Number(form.get("days")) }),
      }),
      "License issued",
    );
    if (result) setIssued(result.token);
  }

  async function reissue(row) {
    const result = await run(() => api(`/platform/v1/licenses/${row.id}/token`, { method: "POST" }));
    if (result) setIssued(result.token);
  }

  async function showAdmins(event) {
    event.preventDefault();
    setError("");
    try {
      setAdmins(await api(`/platform/v1/tenants/${tenantId}/admins`));
    } catch (exc) {
      setError(exc.message);
    }
  }

  function saveInstall(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    return run(() => api("/platform/v1/install-license", { method: "PUT", body: JSON.stringify({ token: String(form.get("token")).trim() }) }), "License installed");
  }

  return (
    <>
      <div>
        <h1 className="page-title">Licenses and tiers</h1>
        <p className="lede">Set a tenant&apos;s tier by hand, issue signed licenses for self-hosted installs, and see each organisation&apos;s admins.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="card">
        <h2>Licenses</h2>
        <DataTable empty="No licenses yet." rows={licenses} columns={[
          { key: "org_name", label: "Organisation" },
          { key: "kind", label: "Kind" },
          { key: "tier", label: "Tier", render: (row) => <Badge value={row.tier} /> },
          { key: "status", label: "Status", render: (row) => <Badge value={row.status} /> },
          { key: "seats", label: "Seats", render: (row) => row.seats ?? "plan default" },
          { key: "expires_at", label: "Ends", render: (row) => (row.expires_at || row.current_period_end || "").slice(0, 10) },
          { key: "last_checkin_at", label: "Last check-in", render: (row) => (row.last_checkin_at || "").slice(0, 16).replace("T", " ") },
          { key: "actions", label: "", render: (row) => (
            <div className="button-row">
              {row.kind === "self_hosted" ? <button className="btn-secondary" type="button" onClick={() => reissue(row)}>Show token</button> : null}
              {row.status !== "revoked" ? <button className="btn-danger" type="button" onClick={() => run(() => api(`/platform/v1/licenses/${row.id}/revoke`, { method: "POST" }), "License revoked")}>Revoke</button> : null}
            </div>
          ) },
        ]} />
      </section>
      <section className="card">
        <h2>Set a tenant&apos;s tier</h2>
        <form onSubmit={setTier} className="form-grid">
          <Field label="Tenant"><select name="tenant" data-testid="tier-tenant">{tenants.map((tenant) => <option key={tenant.id} value={tenant.id}>{tenant.slug}</option>)}</select></Field>
          <Field label="Tier"><select name="tier" data-testid="tier-value" defaultValue="business"><option>starter</option><option>business</option><option>enterprise</option></select></Field>
          <Field label="Status"><select name="status"><option>active</option><option>trialing</option><option>past_due</option><option>canceled</option></select></Field>
          <Field label="Seats (optional)"><input name="seats" type="number" min="1" /></Field>
          <Field label="Days (optional)"><input name="days" type="number" min="1" /></Field>
          <button className="btn" data-testid="tier-save" type="submit">Save tier</button>
        </form>
      </section>
      <section className="card">
        <h2>Issue a self-hosted license</h2>
        <p className="lede">Enterprise tier. The install verifies the token offline and checks in daily with four fields: license id, install id, version and seat count.</p>
        <form onSubmit={issue} className="form-grid">
          <Field label="Organisation"><input name="org" required /></Field>
          <Field label="Seats (optional)"><input name="seats" type="number" min="1" /></Field>
          <Field label="Valid for (days)"><input name="days" type="number" min="1" defaultValue={365} required /></Field>
          <button className="btn" type="submit">Issue license</button>
        </form>
        {issued ? (
          <div>
            <p className="lede">Copy this into the install (Install license, below). It is not stored here; use Show token to mint it again.</p>
            <textarea readOnly rows={5} aria-label="License token" value={issued} onFocus={(event) => event.target.select()} />
          </div>
        ) : null}
      </section>
      <section className="card">
        <h2>Organisation admins</h2>
        <form onSubmit={showAdmins} className="form-grid">
          <Field label="Tenant"><select value={tenantId} onChange={(event) => setTenantId(event.target.value)}>{tenants.map((tenant) => <option key={tenant.id} value={tenant.id}>{tenant.slug}</option>)}</select></Field>
          <button className="btn-secondary" type="submit">Show admins</button>
        </form>
        {admins ? (
          <DataTable empty="This organisation has no admin. Provision one from Tenants." rows={admins.admins} columns={[
            { key: "email", label: "Email" },
            { key: "display_name", label: "Name" },
            { key: "membership_status", label: "Membership", render: (row) => <Badge value={row.membership_status} /> },
            { key: "identity_status", label: "Identity", render: (row) => <Badge value={row.identity_status} /> },
          ]} />
        ) : null}
      </section>
      {install ? (
        <section className="card">
          <h2>Install license</h2>
          {install.deployment === "self_hosted" ? (
            <>
              <p data-testid="install-status">This install is <Badge value={install.status} /> on the <Badge value={install.tier} /> tier{install.reason ? ` (${install.reason})` : ""}.</p>
              <form onSubmit={saveInstall}>
                <textarea name="token" rows={4} aria-label="Install license token" required />
                <div className="button-row"><button className="btn" type="submit">Install license</button></div>
              </form>
            </>
          ) : <p className="lede">This is the cloud registry. It issues licenses; it does not need one.</p>}
        </section>
      ) : null}
      {node()}
    </>
  );
}
