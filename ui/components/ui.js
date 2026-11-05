"use client";

import { useEffect, useState } from "react";

export function Badge({ value }) {
  const key = String(value || "unknown").toLowerCase().replace(/\s+/g, "_");
  return <span className={`badge badge-${key}`}>{value || "unknown"}</span>;
}

export function Banner({ tone = "warn", children }) {
  if (!children) return null;
  return <div className={tone === "error" ? "banner banner-error" : tone === "ok" ? "banner banner-ok" : "banner"} role="status">{children}</div>;
}

export function Empty({ children }) {
  return <p className="empty">{children}</p>;
}

export function Field({ label, children }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  );
}

export function JsonBlock({ value }) {
  return (
    <details>
      <summary>View raw JSON</summary>
      <pre className="json-block">{JSON.stringify(value, null, 2)}</pre>
    </details>
  );
}

export function Modal({ title, children, onClose }) {
  useEffect(() => {
    function onKey(event) {
      if (event.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title} onMouseDown={(event) => event.stopPropagation()}>
        <h2>{title}</h2>
        {children}
      </div>
    </div>
  );
}

export function useToasts() {
  const [toasts, setToasts] = useState([]);
  function push(text) {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((current) => [...current, { id, text }]);
    setTimeout(() => setToasts((current) => current.filter((item) => item.id !== id)), 4500);
  }
  function node() {
    return (
      <div className="toast-stack" aria-live="polite">
        {toasts.map((toast) => (
          <div className="toast" key={toast.id}>{toast.text}</div>
        ))}
      </div>
    );
  }
  return { push, node };
}

export function DataTable({ columns, rows, empty }) {
  if (!rows?.length) return <Empty>{empty}</Empty>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>{columns.map((column) => <th key={column.key}>{column.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={row.id || row.trace_id || row.email || index}>
              {columns.map((column) => <td key={column.key}>{column.render ? column.render(row) : row[column.key]}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
