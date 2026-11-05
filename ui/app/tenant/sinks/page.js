"use client";

import { useEffect, useState } from "react";
import { api, ApiError } from "../../../lib/api";
import { Banner, DataTable, Field, useToasts } from "../../../components/ui";

export default function SinksPage() {
  const { push, node } = useToasts();
  const [rows, setRows] = useState([]);
  const [sinkType, setSinkType] = useState("mock");
  const [locator, setLocator] = useState("mock://local");
  const [error, setError] = useState("");

  async function load() {
    setRows(await api("/tenant/v1/sinks"));
  }

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, []);

  async function createSink(event) {
    event.preventDefault();
    setError("");
    try {
      await api("/tenant/v1/sinks", { method: "POST", body: JSON.stringify({ sink_type: sinkType, locator }) });
      push("Sink saved");
      await load();
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Sink rejected");
    }
  }

  return (
    <>
      <div>
        <h1 className="page-title">Audit sinks</h1>
        <p className="lede">Locators point at the tenant sink. Credentials stay outside this form.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="card">
        <DataTable empty="No sinks." rows={rows} columns={[
          { key: "sink_type", label: "Type" },
          { key: "locator", label: "Locator", render: (row) => <span className="mono">{row.locator}</span> },
        ]} />
        <form onSubmit={createSink} className="form-grid">
          <Field label="Type">
            <select value={sinkType} onChange={(event) => setSinkType(event.target.value)}>
              <option value="mock">mock</option>
              <option value="cloudwatch">cloudwatch</option>
              <option value="azure">azure</option>
            </select>
          </Field>
          <Field label="Locator"><input value={locator} onChange={(event) => setLocator(event.target.value)} required /></Field>
          <button className="btn" type="submit">Add sink</button>
        </form>
      </section>
      {node()}
    </>
  );
}
