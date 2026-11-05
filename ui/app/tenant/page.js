"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { api } from "../../lib/api";
import { useSession } from "../../components/Console";
import { Badge, Banner } from "../../components/ui";

async function optional(path) {
  try {
    return await api(path);
  } catch {
    return null;
  }
}

export default function OverviewPage() {
  const session = useSession();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([
      optional("/tenant/v1/policies"),
      optional("/tenant/v1/agents"),
      optional("/tenant/v1/approvals"),
      optional("/tenant/v1/executions"),
      optional("/tenant/v1/financials/risk-overview"),
    ]).then(([policies, agents, approvals, executions, financials]) => {
      setData({ policies: policies || [], agents: agents || [], approvals: approvals || [], executions: executions || [], financials });
    }).catch((exc) => setError(exc.message));
  }, []);

  const plan = session?.tenant?.plan;
  const active = data?.policies?.find((row) => row.status === "active");
  const pending = data?.approvals?.filter((row) => row.status === "pending").length || 0;
  const spend = data?.financials?.total_spend_usd ?? data?.financials?.month_spend_usd ?? null;

  return (
    <>
      <div>
        <h1 className="page-title">{session?.tenant?.display_name || "Tenant"}</h1>
        <p className="lede">{session?.tenant?.slug} · {session?.tenant?.isolation_tier} · {session?.tenant?.region || "no region"}</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="grid grid-4">
        <article className="card kpi"><span>Active policy</span><strong>{active ? `v ${active.floor_version ?? "—"}` : "None"}</strong></article>
        <article className="card kpi"><span>Agents</span><strong>{data ? data.agents.length : "…"}{plan ? ` / ${plan.max_agents}` : ""}</strong></article>
        <article className="card kpi"><span>Monthly ceiling</span><strong>{plan ? `$${plan.monthly_tco_ceiling_usd}` : "—"}</strong></article>
        <article className="card kpi"><span>Pending approvals</span><strong>{data ? pending : "…"}</strong></article>
      </section>
      <section className="card">
        <h2>Recent executions</h2>
        {!data ? <p className="loading">Loading the tenant…</p> : data.executions.length === 0 ? <p className="empty">No executions yet. <Link href="/tenant/runtime/">Run one</Link>.</p> : (
          <ul>
            {data.executions.slice(0, 5).map((row) => (
              <li key={row.trace_id}><Badge value={row.status} /> <span className="mono">{row.trace_id}</span></li>
            ))}
          </ul>
        )}
        {spend !== null ? <p>Recorded spend signal: {String(spend)}</p> : null}
      </section>
    </>
  );
}
