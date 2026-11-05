"use client";

import { useEffect, useState } from "react";
import { api } from "../../../lib/api";
import { Banner, JsonBlock } from "../../../components/ui";
import { useSession } from "../../../components/Console";

export default function FinancialsPage() {
  const session = useSession();
  const [body, setBody] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api("/tenant/v1/financials/risk-overview").then(setBody).catch((exc) => setError(exc.message));
  }, []);

  const scalars = body ? Object.entries(body).filter(([, value]) => ["string", "number", "boolean"].includes(typeof value)) : [];
  const ceiling = session?.tenant?.plan?.monthly_tco_ceiling_usd;

  return (
    <>
      <div>
        <h1 className="page-title">CFO risk</h1>
        <p className="lede">Spend is read from stored ledger rows. Plan ceiling {ceiling ? `$${ceiling}` : "is on the session"}.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="grid grid-4">
        {scalars.map(([key, value]) => (
          <article className="card kpi" key={key}><span>{key}</span><strong>{String(value)}</strong></article>
        ))}
      </section>
      <section className="card">{body ? <JsonBlock value={body} /> : <p className="loading">Loading risk overview…</p>}</section>
    </>
  );
}
