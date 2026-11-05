"use client";

import { useEffect, useState } from "react";
import { api, ApiError } from "../../../lib/api";
import { Badge, Banner, DataTable, Field, JsonBlock, useToasts } from "../../../components/ui";

export default function AgentsPage() {
  const { push, node } = useToasts();
  const [tools, setTools] = useState([]);
  const [agents, setAgents] = useState([]);
  const [policies, setPolicies] = useState([]);
  const [error, setError] = useState("");
  const [tool, setTool] = useState({
    name: "",
    description: "",
    risk_level: "low",
    requires_approval: false,
    param_schema: "{}",
    oci_repository: "",
    artifact_digest: "",
  });
  const [agent, setAgent] = useState({ name: "", persona: "Clerk", policy_id: "" });

  async function load() {
    const [toolRows, agentRows, policyRows] = await Promise.all([
      api("/tenant/v1/tools"),
      api("/tenant/v1/agents"),
      api("/tenant/v1/policies"),
    ]);
    setTools(toolRows);
    setAgents(agentRows);
    setPolicies(policyRows);
    setAgent((current) => ({ ...current, policy_id: current.policy_id || policyRows.find((row) => row.status === "active")?.id || "" }));
  }

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, []);

  async function createTool(event) {
    event.preventDefault();
    setError("");
    let param_schema = null;
    if (tool.param_schema.trim()) {
      try {
        param_schema = JSON.parse(tool.param_schema);
      } catch (exc) {
        setError(`Schema JSON is invalid: ${exc.message}`);
        return;
      }
    }
    try {
      await api("/tenant/v1/tools", {
        method: "POST",
        body: JSON.stringify({
          name: tool.name,
          description: tool.description,
          risk_level: tool.risk_level,
          requires_approval: tool.requires_approval,
          param_schema,
          oci_repository: tool.oci_repository || null,
          artifact_digest: tool.artifact_digest || null,
        }),
      });
      push("Tool registered");
      setTool({ ...tool, name: "", description: "" });
      await load();
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Tool rejected");
    }
  }

  async function createAgent(event) {
    event.preventDefault();
    setError("");
    try {
      await api("/tenant/v1/agents", {
        method: "POST",
        body: JSON.stringify(agent),
      });
      push("Agent created");
      setAgent({ ...agent, name: "" });
      await load();
    } catch (exc) {
      setError(exc.message);
    }
  }

  return (
    <>
      <div>
        <h1 className="page-title">Agents and tools</h1>
        <p className="lede">Tools stay on the tenant map. They are not inserted into the process-global govagent registry.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="grid grid-2">
        <form className="card" onSubmit={createTool}>
          <h2>Register a tool</h2>
          <Field label="Name"><input data-testid="tool-name" value={tool.name} onChange={(event) => setTool({ ...tool, name: event.target.value })} required /></Field>
          <Field label="Description"><input value={tool.description} onChange={(event) => setTool({ ...tool, description: event.target.value })} /></Field>
          <Field label="Risk">
            <select value={tool.risk_level} onChange={(event) => setTool({ ...tool, risk_level: event.target.value })}>
              <option>low</option><option>medium</option><option>high</option>
            </select>
          </Field>
          <label className="check"><input data-testid="tool-approval" type="checkbox" checked={tool.requires_approval} onChange={(event) => setTool({ ...tool, requires_approval: event.target.checked })} /> Requires approval</label>
          <Field label="Param schema JSON"><textarea value={tool.param_schema} onChange={(event) => setTool({ ...tool, param_schema: event.target.value })} /></Field>
          <Field label="Harbor repository"><input value={tool.oci_repository} onChange={(event) => setTool({ ...tool, oci_repository: event.target.value })} placeholder="optional" /></Field>
          <Field label="Artifact digest"><input value={tool.artifact_digest} onChange={(event) => setTool({ ...tool, artifact_digest: event.target.value })} placeholder="sha256:…" /></Field>
          <button className="btn" data-testid="tool-create" type="submit">Register tool</button>
        </form>
        <form className="card" onSubmit={createAgent}>
          <h2>Create an agent</h2>
          <Field label="Name"><input data-testid="agent-name" value={agent.name} onChange={(event) => setAgent({ ...agent, name: event.target.value })} required /></Field>
          <Field label="Persona"><input value={agent.persona} onChange={(event) => setAgent({ ...agent, persona: event.target.value })} required /></Field>
          <Field label="Policy">
            <select data-testid="agent-policy" value={agent.policy_id} onChange={(event) => setAgent({ ...agent, policy_id: event.target.value })} required>
              <option value="">Select a policy</option>
              {policies.map((row) => <option key={row.id} value={row.id}>{row.name} ({row.status})</option>)}
            </select>
          </Field>
          <button className="btn" data-testid="agent-create" type="submit">Create agent</button>
        </form>
      </section>
      <section className="card">
        <h2>Tools</h2>
        <DataTable empty="No tools." rows={tools} columns={[
          { key: "name", label: "Name" },
          { key: "risk_level", label: "Risk", render: (row) => <Badge value={row.risk_level} /> },
          { key: "requires_approval", label: "Approval", render: (row) => row.requires_approval ? "required" : "no" },
          { key: "oci_repository", label: "OCI" },
          { key: "artifact_digest", label: "Digest", render: (row) => <span className="mono">{row.artifact_digest}</span> },
          { key: "schema", label: "Schema", render: (row) => <JsonBlock value={row.param_schema} /> },
        ]} />
      </section>
      <section className="card">
        <h2>Agents</h2>
        <DataTable empty="No agents." rows={agents} columns={[
          { key: "name", label: "Name" },
          { key: "persona", label: "Persona" },
          { key: "status", label: "Status", render: (row) => <Badge value={row.status} /> },
          { key: "policy_id", label: "Policy", render: (row) => <span className="mono">{row.policy_id}</span> },
        ]} />
      </section>
      {node()}
    </>
  );
}
