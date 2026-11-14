"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "../../../lib/api";
import { Badge, Banner, JsonBlock, useToasts } from "../../../components/ui";
import { useSession } from "../../../components/Console";

const EXAMPLE = {
  id: "acme-banned-topics",
  version: 1,
  title: "Acme banned topics",
  controls: ["EU-AI-ACT-ART-9"],
  rules: { block_categories: [{ category: "competitor pricing", phrases: ["competitor price list"] }] },
  evidence: ["trace_count", "blocked_by_pack"],
};

export default function PacksPage() {
  const session = useSession();
  const { push, node } = useToasts();
  const [data, setData] = useState(null);
  const [evidence, setEvidence] = useState(null);
  const [error, setError] = useState("");
  const [custom, setCustom] = useState(JSON.stringify(EXAMPLE, null, 2));
  const canWrite = (session?.permissions || []).includes("tenant.packs.write");

  const load = useCallback(async () => {
    const [packs, ev] = await Promise.all([api("/tenant/v1/packs"), api("/tenant/v1/packs/evidence")]);
    setData(packs);
    setEvidence(ev);
  }, []);

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, [load]);

  async function toggle(pack) {
    setError("");
    try {
      await api(`/tenant/v1/packs/${pack.id}/${pack.enabled ? "disable" : "enable"}`, { method: "POST" });
      push(`${pack.title} ${pack.enabled ? "disabled" : "enabled"}`);
      await load();
    } catch (exc) {
      setError(exc.message);
    }
  }

  async function createCustom(event) {
    event.preventDefault();
    setError("");
    try {
      await api("/tenant/v1/packs/custom", { method: "POST", body: JSON.stringify(JSON.parse(custom)) });
      push("Custom pack created");
      await load();
    } catch (exc) {
      setError(exc.message);
    }
  }

  async function removeCustom(pack) {
    setError("");
    try {
      await api(`/tenant/v1/packs/custom/${pack.id}`, { method: "DELETE" });
      push("Custom pack deleted");
      await load();
    } catch (exc) {
      setError(exc.message);
    }
  }

  const sections = Object.fromEntries((evidence?.packs || []).map((item) => [item.pack_id, item]));
  return (
    <>
      <div>
        <h1 className="page-title">Policy packs</h1>
        <p className="lede">One switch turns a ready-made set of EU AI Act controls on for this organisation. Packs only add rules; they never relax your policy.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      {data ? <Banner tone="ok"><span data-testid="packs-disclaimer">{data.disclaimer}</span></Banner> : null}
      {(data?.packs || []).map((pack) => (
        <section className="card" key={pack.id} data-testid={`pack-${pack.id}`}>
          <h2>{pack.title} {pack.custom ? <Badge value="custom" /> : null} {pack.enabled ? <Badge value="enabled" /> : null}</h2>
          <p>{pack.summary}</p>
          <p className="lede">
            {pack.articles.join(", ")}
            {pack.controls.length ? ` · controls: ${pack.controls.map((c) => c.id).join(", ")}` : ""}
          </p>
          <div className="button-row">
            {pack.available ? (
              canWrite ? (
                <button className={pack.enabled ? "btn-secondary" : "btn"} data-testid={`toggle-${pack.id}`} type="button" onClick={() => toggle(pack)}>
                  {pack.enabled ? "Disable" : "Enable"}
                </button>
              ) : null
            ) : (
              <span className="empty">Included from the {pack.unlocked_by} tier. See Billing.</span>
            )}
            {pack.custom && canWrite ? <button className="btn-danger" type="button" onClick={() => removeCustom(pack)}>Delete</button> : null}
          </div>
          {pack.enabled && sections[pack.id] ? (
            <p className="lede" data-testid={`evidence-${pack.id}`}>
              Evidence since {sections[pack.id].enabled_at}: {Object.entries(sections[pack.id].evidence).filter(([, value]) => typeof value !== "object").map(([key, value]) => `${key.replace(/_/g, " ")} ${value}`).join(" · ")}
            </p>
          ) : null}
          {pack.residual_gaps.length ? (
            <details>
              <summary>What this pack does not cover</summary>
              <ul>{pack.residual_gaps.map((gap) => <li key={gap}>{gap}</li>)}</ul>
            </details>
          ) : null}
        </section>
      ))}
      {evidence ? <section className="card"><h2>Evidence</h2><JsonBlock value={evidence} /></section> : null}
      {canWrite && data?.tier === "enterprise" ? (
        <section className="card">
          <h2>Custom pack</h2>
          <p className="lede">Same engine and the same tighten-only rules as the built-in packs.</p>
          <form onSubmit={createCustom}>
            <textarea aria-label="Custom pack JSON" rows={14} value={custom} onChange={(event) => setCustom(event.target.value)} />
            <div className="button-row"><button className="btn" type="submit">Create custom pack</button></div>
          </form>
        </section>
      ) : null}
      {node()}
    </>
  );
}
