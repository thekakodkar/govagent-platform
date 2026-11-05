"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { api, ApiError } from "../lib/api";
import { Banner, Field } from "../components/ui";

export default function SignInPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [providers, setProviders] = useState([]);
  const [issuer, setIssuer] = useState("");
  const [state, setState] = useState("");
  const [subject, setSubject] = useState("");
  const [authUrl, setAuthUrl] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);

  useEffect(() => {
    api("/platform/v1/session")
      .then((body) => router.replace(body.scope === "platform" ? "/platform/" : "/tenant/"))
      .catch(() => {});
    api("/platform/v1/session/oidc/providers")
      .then((rows) => {
        setProviders(rows || []);
        if (rows?.[0]) setIssuer(rows[0].issuer);
      })
      .catch(() => setProviders([]));
  }, [router]);

  async function route(body) {
    router.replace(body.scope === "platform" ? "/platform/" : "/tenant/");
  }

  async function onPassword(event) {
    event.preventDefault();
    setError("");
    setPending(true);
    try {
      const body = await api("/platform/v1/session", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      await route(body);
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Sign-in failed");
    } finally {
      setPending(false);
    }
  }

  async function startOidc() {
    setError("");
    setPending(true);
    try {
      const body = await api(`/platform/v1/session/oidc/start?issuer=${encodeURIComponent(issuer)}`);
      setState(body.state);
      setAuthUrl(body.authorization_url);
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "SSO could not start");
    } finally {
      setPending(false);
    }
  }

  async function finishOidc(event) {
    event.preventDefault();
    setError("");
    setPending(true);
    try {
      const body = await api("/platform/v1/session/oidc/callback", {
        method: "POST",
        body: JSON.stringify({ state, subject }),
      });
      await route(body);
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "SSO callback failed");
    } finally {
      setPending(false);
    }
  }

  const selected = providers.find((item) => item.issuer === issuer);

  return (
    <div className="auth-screen">
      <section className="auth-hero">
        <div>
          <p className="eyebrow">govagent-platform</p>
          <h1>Governance with a signed session, not a shared token.</h1>
          <p>Operators provision tenants. Tenant admins legislate policy, tools, and human approval. The cookie stays HttpOnly.</p>
        </div>
        <p>API reference stays at <a href="/docs">/docs</a> on this same origin.</p>
      </section>
      <section className="auth-panel">
        <div className="auth-card">
          <h2>Sign in</h2>
          <Banner tone="error">{error}</Banner>
          <form onSubmit={onPassword}>
            <Field label="Email">
              <input data-testid="sign-in-email" autoComplete="username" value={email} onChange={(event) => setEmail(event.target.value)} required />
            </Field>
            <Field label="Password">
              <input data-testid="sign-in-password" type="password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} required />
            </Field>
            <button className="btn" data-testid="sign-in-submit" type="submit" disabled={pending}>Sign in</button>
          </form>
          <hr />
          <h2>Single sign-on</h2>
          {providers.length === 0 ? <p className="empty">No OIDC providers are configured yet.</p> : (
            <>
              <Field label="Identity provider">
                <select data-testid="oidc-issuer" value={issuer} onChange={(event) => setIssuer(event.target.value)}>
                  {providers.map((item) => <option key={item.id || item.issuer} value={item.issuer}>{item.issuer}</option>)}
                </select>
              </Field>
              <button className="btn-secondary" type="button" onClick={startOidc} disabled={pending || !issuer}>Start SSO</button>
              {authUrl ? <p>Authorization URL: <a href={authUrl}>{authUrl}</a></p> : null}
              {selected?.stub ? (
                <form onSubmit={finishOidc}>
                  <Field label="Stub subject">
                    <input data-testid="oidc-subject" value={subject} onChange={(event) => setSubject(event.target.value)} required />
                  </Field>
                  <button className="btn" type="submit" disabled={pending || !state}>Complete stub callback</button>
                </form>
              ) : null}
            </>
          )}
        </div>
      </section>
    </div>
  );
}
