"use client";

import { useEffect, useState } from "react";
import { api, ApiError } from "../../../lib/api";
import { Badge, Banner, DataTable, Field, useToasts } from "../../../components/ui";

export default function IdentityPage() {
  const { push, node } = useToasts();
  const [members, setMembers] = useState([]);
  const [roles, setRoles] = useState([]);
  const [hitl, setHitl] = useState({ weights: {}, assignments: [] });
  const [providers, setProviders] = useState([]);
  const [groups, setGroups] = useState([]);
  const [scimUsers, setScimUsers] = useState([]);
  const [error, setError] = useState("");
  const [scimLocked, setScimLocked] = useState("");
  const [invite, setInvite] = useState({ email: "", display_name: "", password: "", role_code: "tenant_auditor" });
  const [assignment, setAssignment] = useState({ identity_id: "", hitl_role: "Director" });
  const [provider, setProvider] = useState({ issuer: "https://idp.example", client_id: "tenant-ui", client_secret_locator: "stub://tenant" });
  const [scimUser, setScimUser] = useState({ userName: "", displayName: "" });
  const [groupName, setGroupName] = useState("");

  async function load() {
    // SCIM is an Enterprise feature: a 402 means "not in your tier", not a failed page.
    const optional = (path) => api(path).catch((exc) => {
      if (exc.status === 402) return { locked: exc.message };
      throw exc;
    });
    const [memberRows, roleRows, hitlBody, providerRows, userBody, groupBody] = await Promise.all([
      api("/tenant/v1/members"),
      api("/tenant/v1/roles"),
      api("/tenant/v1/hitl-assignments"),
      api("/tenant/v1/oidc-providers"),
      optional("/tenant/v1/scim/v2/Users"),
      optional("/tenant/v1/scim/v2/Groups"),
    ]);
    setScimLocked(userBody.locked || "");
    setMembers(memberRows);
    setRoles(roleRows);
    setHitl(hitlBody);
    setProviders(providerRows);
    setScimUsers(userBody.Resources || []);
    setGroups(groupBody.Resources || []);
    setAssignment((current) => ({ ...current, identity_id: current.identity_id || memberRows[0]?.identity_id || "", hitl_role: Object.keys(hitlBody.weights || {})[0] || "Director" }));
  }

  useEffect(() => {
    load().catch((exc) => setError(exc.message));
  }, []);

  async function run(action, success) {
    setError("");
    try {
      await action();
      push(success);
      await load();
    } catch (exc) {
      setError(exc instanceof ApiError ? exc.message : "Request failed");
    }
  }

  const weights = Object.entries(hitl.weights || {});

  return (
    <>
      <div>
        <h1 className="page-title">Identity</h1>
        <p className="lede">Memberships, role grants, HITL weights, OIDC, and SCIM users and groups for this tenant only.</p>
      </div>
      <Banner tone="error">{error}</Banner>
      <section className="card">
        <h2>Members</h2>
        <DataTable empty="No members." rows={members} columns={[
          { key: "email", label: "Email" },
          { key: "display_name", label: "Name" },
          { key: "status", label: "Status", render: (row) => <Badge value={row.status} /> },
          { key: "roles", label: "Roles", render: (row) => row.roles.join(", ") || "—" },
          { key: "hitl_role", label: "HITL" },
        ]} />
      </section>
      <section className="grid grid-2">
        <form className="card" onSubmit={(event) => {
          event.preventDefault();
          run(async () => {
            const created = await api("/tenant/v1/identities", { method: "POST", body: JSON.stringify({ email: invite.email, display_name: invite.display_name, password: invite.password }) });
            await api("/tenant/v1/memberships", { method: "POST", body: JSON.stringify({ identity_id: created.id }) });
            await api(`/tenant/v1/memberships/${created.id}/roles`, { method: "POST", body: JSON.stringify({ role_code: invite.role_code }) });
          }, "Member invited");
        }}>
          <h2>Invite a member</h2>
          <Field label="Email"><input value={invite.email} onChange={(event) => setInvite({ ...invite, email: event.target.value })} required /></Field>
          <Field label="Display name"><input value={invite.display_name} onChange={(event) => setInvite({ ...invite, display_name: event.target.value })} required /></Field>
          <Field label="Password"><input type="password" minLength={8} value={invite.password} onChange={(event) => setInvite({ ...invite, password: event.target.value })} required /></Field>
          <Field label="Role">
            <select value={invite.role_code} onChange={(event) => setInvite({ ...invite, role_code: event.target.value })}>
              {roles.map((role) => <option key={role.id} value={role.code}>{role.display_name}</option>)}
            </select>
          </Field>
          <button className="btn" type="submit">Invite</button>
        </form>
        <form className="card" onSubmit={(event) => {
          event.preventDefault();
          run(() => api(`/tenant/v1/hitl-assignments/${assignment.identity_id}`, { method: "PUT", body: JSON.stringify({ hitl_role: assignment.hitl_role }) }), "HITL role assigned");
        }}>
          <h2>HITL weight</h2>
          <Field label="Member">
            <select data-testid="hitl-identity" value={assignment.identity_id} onChange={(event) => setAssignment({ ...assignment, identity_id: event.target.value })}>
              {members.map((row) => <option key={row.identity_id} value={row.identity_id}>{row.email}</option>)}
            </select>
          </Field>
          <Field label="Voter role">
            <select data-testid="hitl-role" value={assignment.hitl_role} onChange={(event) => setAssignment({ ...assignment, hitl_role: event.target.value })}>
              {weights.map(([role, weight]) => <option key={role} value={role}>{role} ({weight})</option>)}
            </select>
          </Field>
          <button className="btn" data-testid="hitl-assign" type="submit">Assign</button>
        </form>
      </section>
      <section className="card">
        <h2>Roles</h2>
        <DataTable empty="No roles." rows={roles} columns={[
          { key: "code", label: "Code" },
          { key: "display_name", label: "Name" },
          { key: "is_system", label: "System", render: (row) => row.is_system ? "yes" : "custom" },
          { key: "permissions", label: "Permissions", render: (row) => row.permissions.join(", ") },
        ]} />
      </section>
      <section className="grid grid-2">
        <form className="card" onSubmit={(event) => {
          event.preventDefault();
          run(() => api("/tenant/v1/oidc-providers", { method: "POST", body: JSON.stringify(provider) }), "OIDC provider saved");
        }}>
          <h2>OIDC provider</h2>
          <DataTable empty="No tenant providers." rows={providers} columns={[{ key: "issuer", label: "Issuer" }, { key: "client_id", label: "Client" }]} />
          <Field label="Issuer"><input value={provider.issuer} onChange={(event) => setProvider({ ...provider, issuer: event.target.value })} required /></Field>
          <Field label="Client id"><input value={provider.client_id} onChange={(event) => setProvider({ ...provider, client_id: event.target.value })} required /></Field>
          <Field label="Secret locator"><input value={provider.client_secret_locator} onChange={(event) => setProvider({ ...provider, client_secret_locator: event.target.value })} required /></Field>
          <button className="btn" type="submit">Save provider</button>
        </form>
        <div className="card">
          <h2>SCIM</h2>
          {scimLocked ? <p className="lede" data-testid="scim-locked">{scimLocked}</p> : <>
          <form onSubmit={(event) => {
            event.preventDefault();
            run(() => api("/tenant/v1/scim/v2/Users", { method: "POST", body: JSON.stringify(scimUser) }), "SCIM user created");
          }}>
            <Field label="userName"><input value={scimUser.userName} onChange={(event) => setScimUser({ ...scimUser, userName: event.target.value })} required /></Field>
            <Field label="displayName"><input value={scimUser.displayName} onChange={(event) => setScimUser({ ...scimUser, displayName: event.target.value })} /></Field>
            <button className="btn" type="submit">Create SCIM user</button>
          </form>
          <ul>
            {scimUsers.map((user) => (
              <li key={user.id}>
                {user.userName} <Badge value={user.active ? "active" : "revoked"} />
                <button className="btn-secondary" type="button" onClick={() => run(() => api(`/tenant/v1/scim/v2/Users/${user.id}`, { method: "PUT", body: JSON.stringify({ active: !user.active }) }), "Membership updated")}>{user.active ? "Revoke" : "Restore"}</button>
              </li>
            ))}
          </ul>
          <form onSubmit={(event) => {
            event.preventDefault();
            run(() => api("/tenant/v1/scim/v2/Groups", { method: "POST", body: JSON.stringify({ displayName: groupName }) }), "SCIM group created");
          }}>
            <Field label="Group display name"><input value={groupName} onChange={(event) => setGroupName(event.target.value)} required /></Field>
            <button className="btn" type="submit">Create group</button>
          </form>
          <ul>{groups.map((group) => <li key={group.id}>{group.displayName}</li>)}</ul>
          </>}
        </div>
      </section>
      {node()}
    </>
  );
}
