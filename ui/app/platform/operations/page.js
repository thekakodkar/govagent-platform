"use client";

import { useEffect, useState } from "react";
import { api, ApiError } from "../../../lib/api";
import { Badge, Banner, DataTable, Field, JsonBlock, useToasts } from "../../../components/ui";

export default function OperationsPage() {
  const { push, node } = useToasts();
  const [events, setEvents] = useState([]);
  const [providers, setProviders] = useState([]);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [issuer, setIssuer] = useState("https://idp.example");
  const [clientId, setClientId] = useState("platform-ui");
  const [locator, setLocator] = useState("stub://local");

  async function load() {
    const [audit, oidc] = await Promise.all([
      api("/platform/v1/audit-events"),
      api("/platform/v1/oidc-providers"),
    ]);
    setEvents(audit);
    setProviders(oidc);
  }

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, []);

  async function purge() {
    setError("");
    try {
      const body = await api("/platform/v1/retention/purge", { method: "POST" });
      setResult(body);
      push("Retention purge finished");
      await load();
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Purge failed");
    }
  }

  async function addProvider(event) {
    event.preventDefault();
    setError("");
    try {
      await api("/platform/v1/oidc-providers", {
        method: "POST",
        body: JSON.stringify({ issuer, client_id: clientId, client_secret_locator: locator }),
      });
      push("OIDC provider registered");
      await load();
    } catch (exc) {
      setError(exc.message);
    }
  }

  return (
    <>
      <div>
        <h1 className="page-title">Operations</h1>
        <p className="lede">Purge archives old execution snapshots and leaves the audit log and fiscal ledger untouched. Operator audit events are the rows with no tenant id.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="card">
        <h2>Retention</h2>
        <button className="btn" type="button" onClick={purge}>Purge expired snapshots</button>
        {result ? <JsonBlock value={result} /> : null}
      </section>
      <section className="card">
        <h2>Sign-in providers</h2>
        <p className="lede">Store a locator, never the secret itself. stub:// providers can complete login from the sign-in page.</p>
        <DataTable
          empty="No providers yet."
          rows={providers}
          columns={[
            { key: "issuer", label: "Issuer" },
            { key: "client_id", label: "Client id" },
            { key: "stub", label: "Mode", render: (row) => <Badge value={row.stub ? "stub" : "locator"} /> },
          ]}
        />
        <form onSubmit={addProvider} className="form-grid">
          <Field label="Issuer"><input value={issuer} onChange={(event) => setIssuer(event.target.value)} required /></Field>
          <Field label="Client id"><input value={clientId} onChange={(event) => setClientId(event.target.value)} required /></Field>
          <Field label="Secret locator"><input value={locator} onChange={(event) => setLocator(event.target.value)} required /></Field>
          <button className="btn" type="submit">Register provider</button>
        </form>
      </section>
      <section className="card">
        <h2>Operator audit</h2>
        <DataTable
          empty="No operator audit events yet."
          rows={events}
          columns={[
            { key: "created_at", label: "When" },
            { key: "action", label: "Action" },
            { key: "target_type", label: "Target" },
            { key: "target_id", label: "Id", render: (row) => <span className="mono">{row.target_id}</span> },
            { key: "after", label: "After", render: (row) => <JsonBlock value={row.after} /> },
          ]}
        />
      </section>
      {node()}
    </>
  );
}
