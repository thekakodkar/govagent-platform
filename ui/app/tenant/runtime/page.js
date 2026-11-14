"use client";

import { useEffect, useState } from "react";
import { api, ApiError } from "../../../lib/api";
import { Badge, Banner, DataTable, Field, JsonBlock, useToasts } from "../../../components/ui";

export default function RuntimePage() {
  const { push, node } = useToasts();
  const [agents, setAgents] = useState([]);
  const [agentId, setAgentId] = useState("");
  const [task, setTask] = useState("Record the controlled task");
  const [result, setResult] = useState(null);
  const [rows, setRows] = useState([]);
  const [detail, setDetail] = useState(null);
  const [error, setError] = useState("");

  async function load() {
    const [agentRows, executions] = await Promise.all([
      api("/tenant/v1/agents"),
      api("/tenant/v1/executions"),
    ]);
    setAgents(agentRows);
    setRows(executions);
    setAgentId((current) => current || agentRows[0]?.id || "");
  }

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, []);

  async function evaluate(event) {
    event.preventDefault();
    setError("");
    try {
      const body = await api(`/tenant/v1/agents/${agentId}/evaluate`, {
        method: "POST",
        body: JSON.stringify({ task }),
      });
      setResult(body);
      push(`Evaluation ${body.status}`);
      await load();
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Evaluation failed");
    }
  }

  async function openTrace(traceId) {
    setDetail(await api(`/tenant/v1/executions/${encodeURIComponent(traceId)}`));
  }

  return (
    <>
      <div>
        <h1 className="page-title">Live evaluation</h1>
        <p className="lede">Run a task against one agent. Blocked, pending, and quota results stay structured instead of a raw dump.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <form className="card" onSubmit={evaluate}>
        <Field label="Agent">
          <select data-testid="eval-agent" value={agentId} onChange={(event) => setAgentId(event.target.value)} required>
            <option value="">Select an agent</option>
            {agents.map((row) => <option key={row.id} value={row.id}>{row.name}</option>)}
          </select>
        </Field>
        <Field label="Task"><textarea data-testid="eval-task" value={task} onChange={(event) => setTask(event.target.value)} required /></Field>
        <button className="btn" data-testid="eval-run" type="submit" disabled={!agentId}>Evaluate</button>
        {result ? (
          <div data-testid="eval-result">
            <p><Badge value={result.status} /> {result.trace_id ? <span className="mono">{result.trace_id}</span> : null}</p>
            {result.output ? <p>{result.output}</p> : null}
            <JsonBlock value={result} />
          </div>
        ) : null}
      </form>
      <section className="card">
        <h2>Past executions</h2>
        <DataTable
          empty="No snapshots yet."
          rows={rows}
          columns={[
            { key: "created_at", label: "When" },
            { key: "status", label: "Status", render: (row) => <Badge value={row.status} /> },
            { key: "trace_id", label: "Trace", render: (row) => <button className="btn-secondary" type="button" onClick={() => openTrace(row.trace_id)}>{row.trace_id}</button> },
            { key: "task_input", label: "Task" },
          ]}
        />
        {detail ? <JsonBlock value={detail} /> : null}
      </section>
      {node()}
    </>
  );
}
