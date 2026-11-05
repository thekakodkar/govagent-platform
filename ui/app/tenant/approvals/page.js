"use client";

import { useEffect, useState } from "react";
import { api, ApiError } from "../../../lib/api";
import { Badge, Banner, DataTable, JsonBlock, useToasts } from "../../../components/ui";

export default function ApprovalsPage() {
  const { push, node } = useToasts();
  const [rows, setRows] = useState([]);
  const [selected, setSelected] = useState(null);
  const [error, setError] = useState("");

  async function load() {
    const body = await api("/tenant/v1/approvals");
    setRows(body);
    setSelected((current) => body.find((row) => row.id === current?.id) || null);
  }

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, []);

  async function vote(decision) {
    setError("");
    try {
      const body = await api(`/tenant/v1/approvals/${selected.id}/votes`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      });
      setSelected(body);
      push(`Vote recorded: ${decision}`);
      await load();
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Vote failed");
    }
  }

  return (
    <>
      <div>
        <h1 className="page-title">Approvals</h1>
        <p className="lede">Pending requests show the tool, the amount, and the weight still required. A vote uses the HITL role assigned to you.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="card">
        <DataTable
          empty="No approval requests."
          rows={rows}
          columns={[
            { key: "status", label: "Status", render: (row) => <Badge value={row.status} /> },
            { key: "risk_tier", label: "Tier" },
            { key: "required_score", label: "Required" },
            { key: "trace_id", label: "Trace", render: (row) => <span className="mono">{row.trace_id}</span> },
            { key: "tool", label: "Tool", render: (row) => row.context?.tool || "—" },
            { key: "open", label: "", render: (row) => <button className="btn-secondary" data-testid={`approval-${row.id}`} type="button" onClick={() => setSelected(row)}>Open</button> },
          ]}
        />
      </section>
      {selected ? (
        <section className="card">
          <h2><Badge value={selected.status} /> {selected.risk_tier}</h2>
          <p>Required score {selected.required_score}. Tool {selected.context?.tool || "unknown"}.</p>
          <JsonBlock value={selected.context} />
          <h3>Votes</h3>
          {selected.signatures?.length ? (
            <ul>
              {selected.signatures.map((item) => (
                <li key={`${item.identity_id}-${item.decision}`}>{item.role} · weight {item.weight} · {item.decision}</li>
              ))}
            </ul>
          ) : <p className="empty">No votes yet.</p>}
          {selected.status === "pending" ? (
            <div className="button-row">
              <button className="btn" data-testid="vote-approve" type="button" onClick={() => vote("APPROVED")}>Approve</button>
              <button className="btn-danger" data-testid="vote-reject" type="button" onClick={() => vote("REJECTED")}>Reject</button>
            </div>
          ) : null}
        </section>
      ) : null}
      {node()}
    </>
  );
}
