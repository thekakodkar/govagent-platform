"use client";

import { useEffect, useState } from "react";
import { api, ApiError } from "../../../lib/api";
import { TENANT_POLICY_TEMPLATE, pretty } from "../../../lib/templates";
import { Badge, Banner, DataTable, Field, JsonBlock, useToasts } from "../../../components/ui";

export default function TenantPoliciesPage() {
  const { push, node } = useToasts();
  const [rows, setRows] = useState([]);
  const [floor, setFloor] = useState(null);
  const [name, setName] = useState("Operating policy");
  const [text, setText] = useState(pretty(TENANT_POLICY_TEMPLATE));
  const [error, setError] = useState("");
  const [selected, setSelected] = useState(null);

  async function load() {
    const [policies, activeFloor] = await Promise.all([
      api("/tenant/v1/policies"),
      api("/tenant/v1/policy-floor").catch(() => null),
    ]);
    setRows(policies);
    setFloor(activeFloor);
  }

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, []);

  async function draft(event) {
    event.preventDefault();
    setError("");
    let document;
    try {
      document = JSON.parse(text);
    } catch (exc) {
      setError(`JSON is invalid: ${exc.message}`);
      return;
    }
    try {
      await api("/tenant/v1/policies", { method: "POST", body: JSON.stringify({ name, document }) });
      push("Draft saved");
      await load();
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Draft rejected");
    }
  }

  async function activate(row) {
    setError("");
    try {
      await api(`/tenant/v1/policies/${row.id}/activate`, { method: "POST" });
      push(`${row.name} is active`);
      await load();
    } catch (exc) {
      setError(exc.message);
    }
  }

  return (
    <>
      <div>
        <h1 className="page-title">Tenant policies</h1>
        <p className="lede">A tenant document must be stricter than the active global floor. Rejection reasons come back with the response.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      {floor ? <section className="card"><h2>Active floor v{floor.version}</h2><JsonBlock value={floor.document} /></section> : <Banner>No active global floor yet. An operator has to activate one before a tenant policy can.</Banner>}
      <section className="card">
        <DataTable
          empty="No tenant policies yet."
          rows={rows}
          columns={[
            { key: "name", label: "Name" },
            { key: "status", label: "Status", render: (row) => <Badge value={row.status} /> },
            { key: "floor_version", label: "Floor" },
            { key: "checksum", label: "Checksum", render: (row) => <span className="mono">{row.checksum.slice(0, 12)}</span> },
            {
              key: "actions",
              label: "Actions",
              render: (row) => (
                <div className="row-actions">
                  <button className="btn-secondary" type="button" onClick={() => setSelected(row)}>Inspect</button>
                  {row.status !== "retired" ? <button className="btn" data-testid={`activate-${row.name}`} type="button" onClick={() => activate(row)}>Activate</button> : null}
                </div>
              ),
            },
          ]}
        />
        {selected ? <JsonBlock value={selected.document} /> : null}
      </section>
      <section className="card">
        <h2>Author a draft</h2>
        <form onSubmit={draft}>
          <Field label="Name"><input data-testid="policy-name" value={name} onChange={(event) => setName(event.target.value)} required /></Field>
          <Field label="Policy JSON"><textarea data-testid="policy-json" value={text} onChange={(event) => setText(event.target.value)} spellCheck={false} /></Field>
          <button className="btn" data-testid="policy-draft" type="submit">Save draft</button>
        </form>
      </section>
      {node()}
    </>
  );
}
