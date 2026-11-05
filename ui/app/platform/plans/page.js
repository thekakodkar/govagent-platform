"use client";

import { useEffect, useState } from "react";
import { api, ApiError } from "../../../lib/api";
import { Banner, DataTable, Field, useToasts } from "../../../components/ui";

const EMPTY = { code: "", name: "", max_agents: "5", monthly_tco_ceiling_usd: "100", retention_days: "30", features: "{}" };

export default function PlansPage() {
  const { push, node } = useToasts();
  const [plans, setPlans] = useState([]);
  const [form, setForm] = useState(EMPTY);
  const [error, setError] = useState("");

  async function load() {
    setPlans(await api("/platform/v1/plans"));
  }

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, []);

  function set(key, value) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  async function createPlan(event) {
    event.preventDefault();
    setError("");
    let features = {};
    try {
      features = form.features.trim() ? JSON.parse(form.features) : {};
    } catch (exc) {
      setError(`Features JSON is invalid: ${exc.message}`);
      return;
    }
    try {
      await api("/platform/v1/plans", {
        method: "POST",
        body: JSON.stringify({
          code: form.code,
          name: form.name,
          max_agents: Number(form.max_agents),
          monthly_tco_ceiling_usd: form.monthly_tco_ceiling_usd,
          retention_days: Number(form.retention_days),
          features,
        }),
      });
      setForm(EMPTY);
      push("Plan created");
      await load();
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Could not create plan");
    }
  }

  return (
    <>
      <div>
        <h1 className="page-title">Plans</h1>
        <p className="lede">The seeded community plan is already here. New plans set agent capacity, monthly TCO, and snapshot retention.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="card">
        <DataTable
          empty="No plans are visible."
          rows={plans}
          columns={[
            { key: "code", label: "Code" },
            { key: "name", label: "Name" },
            { key: "max_agents", label: "Max agents" },
            { key: "monthly_tco_ceiling_usd", label: "Monthly ceiling" },
            { key: "retention_days", label: "Retention days" },
            { key: "features", label: "Features", render: (row) => <span className="mono">{JSON.stringify(row.features || {})}</span> },
          ]}
        />
      </section>
      <section className="card">
        <h2>Create a plan</h2>
        <form onSubmit={createPlan} className="form-grid">
          <Field label="Code"><input data-testid="plan-code" value={form.code} onChange={(event) => set("code", event.target.value)} required /></Field>
          <Field label="Name"><input value={form.name} onChange={(event) => set("name", event.target.value)} required /></Field>
          <Field label="Max agents"><input type="number" min="1" value={form.max_agents} onChange={(event) => set("max_agents", event.target.value)} required /></Field>
          <Field label="Monthly TCO ceiling USD"><input value={form.monthly_tco_ceiling_usd} onChange={(event) => set("monthly_tco_ceiling_usd", event.target.value)} required /></Field>
          <Field label="Retention days"><input type="number" min="1" value={form.retention_days} onChange={(event) => set("retention_days", event.target.value)} required /></Field>
          <Field label="Features JSON"><textarea value={form.features} onChange={(event) => set("features", event.target.value)} /></Field>
          <button className="btn" type="submit">Create plan</button>
        </form>
      </section>
      {node()}
    </>
  );
}
