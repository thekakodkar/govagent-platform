"use client";

import { useEffect, useState } from "react";
import { api } from "../../../lib/api";
import { Badge, Banner, DataTable, JsonBlock } from "../../../components/ui";

export default function CompliancePage() {
  const [dossier, setDossier] = useState(null);
  const [events, setEvents] = useState([]);
  const [error, setError] = useState("");
  const [locked, setLocked] = useState("");

  useEffect(() => {
    api("/tenant/v1/audit-events").then(setEvents).catch((exc) => setError(exc.message));
    api("/tenant/v1/compliance/export")
      .then(setDossier)
      .catch((exc) => {
        // 402 means the tier does not include audit export; say so instead of showing a failure.
        if (exc.status === 402) setLocked(exc.message);
        else setError(exc.message);
      });
  }, []);

  function download() {
    const blob = new Blob([JSON.stringify(dossier, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `compliance-dossier-${dossier?.export_id || "export"}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <>
      <div>
        <h1 className="page-title">Compliance</h1>
        <p className="lede">The dossier is built from this tenant&apos;s stored rows. Download it for an auditor, then read the tenant audit log beside it.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <Banner>{locked}</Banner>
      {dossier ? (
        <section className="card" data-testid="mapped-controls">
          <h2>Mapped controls</h2>
          <p className="lede">
            {dossier.control_mapping_disclaimer} Control mapping v{dossier.control_mapping_version}, govagent {dossier.framework_version}.
          </p>
          <div className="button-row">
            {(dossier.mapped_controls || []).map((id) => (
              <Badge key={id} value={id} />
            ))}
          </div>
        </section>
      ) : null}
      {dossier?.policy_packs?.packs?.length ? (
        <section className="card" data-testid="pack-evidence">
          <h2>Policy pack evidence</h2>
          <p className="lede">{dossier.policy_packs.disclaimer}</p>
          <div className="button-row">
            {dossier.policy_packs.packs.map((pack) => <Badge key={pack.pack_id} value={pack.pack_id} />)}
          </div>
        </section>
      ) : null}
      <section className="card">
        <div className="button-row">
          <button className="btn" data-testid="download-dossier" type="button" onClick={download} disabled={!dossier}>Download JSON</button>
        </div>
        {dossier ? <JsonBlock value={dossier} /> : locked ? null : <p className="loading">Building the dossier…</p>}
      </section>
      <section className="card">
        <h2>Audit log</h2>
        <DataTable empty="No audit events." rows={events} columns={[
          { key: "created_at", label: "When" },
          { key: "action", label: "Action" },
          { key: "actor_scope", label: "Scope", render: (row) => <Badge value={row.actor_scope} /> },
          { key: "target_type", label: "Target" },
          { key: "after", label: "After", render: (row) => <JsonBlock value={row.after} /> },
        ]} />
      </section>
    </>
  );
}
