"use client";

import { useEffect, useState } from "react";
import { api } from "../../../lib/api";
import { Badge, Banner } from "../../../components/ui";

const TIER_BLURB = {
  starter: "Core policy pack, one team, up to 5 members.",
  business: "All EU AI Act packs, single sign-on and audit export. Up to 50 members.",
  enterprise: "SCIM, custom packs, self-hosting and priority support. Seats by contract.",
};

export default function BillingPage() {
  const [info, setInfo] = useState(null);
  const [interval, setInterval] = useState("month");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api("/tenant/v1/billing").then(setInfo).catch((exc) => setError(exc.message));
  }, []);

  async function go(path, body) {
    setBusy(true);
    setError("");
    try {
      const result = await api(path, { method: "POST", body: body ? JSON.stringify(body) : undefined });
      window.location.assign(result.url);
    } catch (exc) {
      setError(exc.message);
      setBusy(false);
    }
  }

  const params = typeof window === "undefined" ? null : new URLSearchParams(window.location.search);
  const checkout = params?.get("checkout");
  const priced = (tier) => info?.available_prices?.includes(`${tier}:${interval}`);
  return (
    <>
      <div>
        <h1 className="page-title">Plan and billing</h1>
        <p className="lede">Your tier decides which features this organisation can use. Payments are handled by Stripe; VAT is calculated there.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      {checkout === "success" ? <Banner tone="ok">Thanks. Your plan updates as soon as Stripe confirms the payment (usually a few seconds).</Banner> : null}
      {checkout === "cancelled" ? <Banner>Checkout was cancelled. Nothing changed.</Banner> : null}
      {info ? (
        <>
          <section className="card" data-testid="billing-current">
            <h2>Current plan: <span data-testid="billing-tier">{info.tier_name}</span></h2>
            <p>
              Seats used: <strong>{info.seats_used}</strong> of <strong>{info.seats ?? "unlimited"}</strong>
              {info.subscription ? <> · subscription <Badge value={info.subscription.status} />{info.subscription.current_period_end ? ` renews or ends ${info.subscription.current_period_end.slice(0, 10)}` : ""}</> : null}
            </p>
            {info.subscription?.status === "past_due" ? <Banner>The last payment failed. Update your card in the billing portal to keep your plan.</Banner> : null}
            <div className="button-row">
              {info.can_manage && info.subscription?.has_billing_account ? (
                <button className="btn-secondary" data-testid="billing-portal" type="button" disabled={busy} onClick={() => go("/tenant/v1/billing/portal")}>Manage billing</button>
              ) : null}
            </div>
          </section>
          {info.can_manage && info.checkout_available ? (
            <section className="card">
              <h2>Change plan</h2>
              <div className="button-row">
                <label><input type="radio" name="interval" checked={interval === "month"} onChange={() => setInterval("month")} /> Monthly</label>
                <label><input type="radio" name="interval" checked={interval === "year"} onChange={() => setInterval("year")} /> Yearly</label>
              </div>
              {["business", "enterprise"].filter((tier) => tier !== info.tier).map((tier) => (
                <div key={tier} className="button-row">
                  <button className="btn" data-testid={`upgrade-${tier}`} type="button" disabled={busy || !priced(tier) || Boolean(info.subscription?.has_billing_account && info.subscription.status !== "canceled")}
                    onClick={() => go("/tenant/v1/billing/checkout", { tier, interval })}>
                    Choose {tier}
                  </button>
                  <span className="lede">{TIER_BLURB[tier]}</span>
                </div>
              ))}
              {info.subscription?.has_billing_account && info.subscription.status !== "canceled" ? <p className="lede">To switch plan or cancel, use Manage billing.</p> : null}
            </section>
          ) : null}
          {!info.can_manage ? <Banner>Ask an organisation admin to change the plan.</Banner> : null}
          {!info.checkout_available && info.can_manage ? <Banner>Online billing is not set up on this deployment. Contact the platform operator to change your plan.</Banner> : null}
          <section className="card">
            <h2>Included features</h2>
            <div className="button-row">{info.features.map((feature) => <Badge key={feature} value={feature.replace(/_/g, " ")} />)}</div>
          </section>
        </>
      ) : <p className="loading">Loading…</p>}
    </>
  );
}
