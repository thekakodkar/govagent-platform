"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useEffect, useState } from "react";
import { api } from "../lib/api";

const SessionContext = createContext(null);
export function useSession() {
  return useContext(SessionContext);
}

const PLATFORM_NAV = [
  ["Tenants", "/platform/"],
  ["Plans", "/platform/plans/"],
  ["Licenses", "/platform/licenses/"],
  ["Global policies", "/platform/policies/"],
  ["Operations", "/platform/operations/"],
];

const TENANT_NAV = [
  ["Overview", "/tenant/"],
  ["Policies", "/tenant/policies/"],
  ["Agents and tools", "/tenant/agents/"],
  ["Evaluate", "/tenant/runtime/"],
  ["Approvals", "/tenant/approvals/"],
  ["Identity", "/tenant/identity/"],
  ["Financials", "/tenant/financials/"],
  ["Compliance", "/tenant/compliance/"],
  ["Policy packs", "/tenant/packs/"],
  ["Plan and billing", "/tenant/billing/"],
  ["Sinks", "/tenant/sinks/"],
];

export function Console({ scope, children }) {
  const pathname = usePathname() || "/";
  const router = useRouter();
  const [session, setSession] = useState(null);

  useEffect(() => {
    let cancelled = false;
    api("/platform/v1/session")
      .then((body) => {
        if (cancelled) return;
        if (body.scope !== scope) {
          router.replace(body.scope === "platform" ? "/platform/" : "/tenant/");
          return;
        }
        setSession(body);
      })
      .catch(() => {
        if (!cancelled) router.replace("/");
      });
    return () => {
      cancelled = true;
    };
  }, [router, scope]);

  async function signOut() {
    try {
      await api("/platform/v1/session", { method: "DELETE" });
    } finally {
      router.replace("/");
      router.refresh();
    }
  }

  if (!session) return <p className="loading">Checking session…</p>;
  const nav = scope === "platform" ? PLATFORM_NAV : TENANT_NAV;
  const current = pathname.endsWith("/") ? pathname : `${pathname}/`;
  return (
    <SessionContext.Provider value={session}>
      <a className="skip" href="#main">Skip to content</a>
      <div className="shell">
        <aside className="sidebar">
          <p className="brand-mark">gov<span>agent</span></p>
          <nav className="nav" aria-label="Primary">
            {nav.map(([label, href]) => (
              <Link key={href} href={href} aria-current={current === href ? "page" : undefined}>{label}</Link>
            ))}
          </nav>
        </aside>
        <div className="workspace">
          <header className="topbar">
            <div className="who">
              <strong>{session.identity.display_name}</strong>
              <span>{session.identity.email} · {session.roles.join(", ") || session.scope}</span>
            </div>
            <button className="btn-secondary" type="button" onClick={signOut}>Sign out</button>
          </header>
          <main id="main" className="content">{children}</main>
        </div>
      </div>
    </SessionContext.Provider>
  );
}
