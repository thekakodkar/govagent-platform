"use client";

import { useEffect, useState } from "react";
import { api, ApiError } from "../../../lib/api";
import { GLOBAL_FLOOR_TEMPLATE, pretty } from "../../../lib/templates";
import { Badge, Banner, DataTable, JsonBlock, useToasts } from "../../../components/ui";

export default function GlobalPoliciesPage() {
  const { push, node } = useToasts();
  const [rows, setRows] = useState([]);
  const [text, setText] = useState(pretty(GLOBAL_FLOOR_TEMPLATE));
  const [error, setError] = useState("");
  const [selected, setSelected] = useState(null);

  async function load() {
    const body = await api("/platform/v1/global-policies");
    setRows(body);
    setSelected((current) => body.find((row) => row.id === current?.id) || body[0] || null);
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
      await api("/platform/v1/global-policies", { method: "POST", body: JSON.stringify({ document }) });
      push("Draft saved");
      await load();
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Draft rejected");
    }
  }

  async function activate(row) {
    setError("");
    try {
      await api(`/platform/v1/global-policies/${row.id}/activate`, { method: "POST" });
      push(`Version ${row.version} is active`);
      await load();
    } catch (exc) {
      setError(exc.message);
    }
  }

  return (
    <>
      <div>
        <h1 className="page-title">Global policies</h1>
        <p className="lede">The active floor is the ceiling tenant policies must stay under. Drafts are validated by the govagent library before they can be activated.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="card">
        <DataTable
          empty="No global policies yet. Author the first floor."
          rows={rows}
          columns={[
            { key: "version", label: "Version" },
            { key: "status", label: "Status", render: (row) => <Badge value={row.status} /> },
            { key: "checksum", label: "Checksum", render: (row) => <span className="mono">{row.checksum.slice(0, 12)}</span> },
            { key: "activated_at", label: "Activated" },
            {
              key: "actions",
              label: "Actions",
              render: (row) => (
                <div className="row-actions">
                  <button className="btn-secondary" type="button" onClick={() => setSelected(row)}>Inspect</button>
                  {row.status === "draft" ? <button className="btn" type="button" onClick={() => activate(row)}>Activate</button> : null}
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
          <label className="field">
            <span>Policy JSON</span>
            <textarea data-testid="global-policy-json" value={text} onChange={(event) => setText(event.target.value)} spellCheck={false} />
          </label>
          <div className="button-row">
            <button className="btn" type="submit">Save draft</button>
            <button className="btn-secondary" type="button" onClick={() => setText(pretty(GLOBAL_FLOOR_TEMPLATE))}>Reset template</button>
          </div>
        </form>
      </section>
      {node()}
    </>
  );
}
