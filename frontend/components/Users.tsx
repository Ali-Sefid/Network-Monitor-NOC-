"use client";

import { useEffect, useState, type FormEvent } from "react";
import { roleNames, useSession } from "@/components/AuthGate";
import {
  createAccount, fetchAccounts, resetAccountPassword, updateAccountAccess,
  type AccountRole, type AuroraAccount,
} from "@/lib/api";

const roles = Object.keys(roleNames) as AccountRole[];

export default function Users() {
  const { account } = useSession();
  const [users, setUsers] = useState<AuroraAccount[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    const request = new AbortController();
    fetchAccounts(request.signal).then(setUsers).catch(() => {
      if (!request.signal.aborted) setError("Could not load accounts.");
    });
    return () => request.abort();
  }, []);

  async function save(action: () => Promise<void>, success: string) {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await action();
      setMessage(success);
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Could not update the account.");
    } finally {
      setBusy(false);
    }
  }

  function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    void save(async () => {
      const created = await createAccount(String(values.get("username")), String(values.get("password")), values.get("role") as AccountRole);
      setUsers(current => [...(current ?? []), created].sort((a, b) => a.username.localeCompare(b.username)));
      form.reset();
    }, "Account created.");
  }

  function saveAccess(event: FormEvent<HTMLFormElement>, user: AuroraAccount) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    void save(async () => {
      const updated = await updateAccountAccess(user.id, values.get("role") as AccountRole, values.has("enabled"));
      setUsers(current => current?.map(row => row.id === updated.id ? updated : row) ?? null);
    }, `Access updated for ${user.username}.`);
  }

  function reset(event: FormEvent<HTMLFormElement>, user: AuroraAccount) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    void save(async () => {
      await resetAccountPassword(user.id, String(values.get("password")));
      form.reset();
      form.closest("details")?.removeAttribute("open");
    }, `Password reset and sessions signed out for ${user.username}.`);
  }

  return <section className="panel account-panel" aria-labelledby="accounts-heading">
    <h2 id="accounts-heading">Aurora accounts</h2>
    <p className="hint">Administrators manage the workspace and accounts. Operators can run discovery, edit topology, and acknowledge alerts. Viewers can read monitoring data.</p>
    {message && <p role="status">{message}</p>}
    {error && <p className="form-problem" role="alert">{error}</p>}
    {users === null && !error && <p role="status">Loading accounts…</p>}
    {users?.map(user => <article className="account-row" key={user.id}>
      <header><h3>{user.username}{user.id === account.id && " (you)"}</h3>
        <p className="hint">{roleNames[user.role]} · {user.enabled ? "Enabled" : "Disabled"}</p></header>
      {user.id !== account.id && <>
        <form className="account-access" key={`${user.role}:${user.enabled}`} onSubmit={event => saveAccess(event, user)}>
          <label className="field">Role<select className="input" name="role" defaultValue={user.role}>
            {roles.map(role => <option value={role} key={role}>{roleNames[role]}</option>)}
          </select></label>
          <label><input type="checkbox" name="enabled" defaultChecked={user.enabled} /> Enabled</label>
          <button className="btn small" disabled={busy}>Save access</button>
        </form>
        <details>
          <summary>Reset password</summary>
          <form className="account-access" onSubmit={event => reset(event, user)}>
            <label className="field">New password<input className="input" name="password" type="password"
              autoComplete="new-password" minLength={12} maxLength={256} required /></label>
            <button className="btn small" disabled={busy}>Reset password and sign out user</button>
          </form>
        </details>
      </>}
    </article>)}
    <details>
      <summary>Add account</summary>
      <form className="account-form" onSubmit={add}>
        <label className="field">Username<input className="input" name="username" minLength={3} maxLength={40} autoComplete="off" required /></label>
        <label className="field">Initial password<input className="input" name="password" type="password" autoComplete="new-password" minLength={12} maxLength={256} required /></label>
        <label className="field">Role<select className="input" name="role" defaultValue="viewer">
          {roles.map(role => <option value={role} key={role}>{roleNames[role]}</option>)}
        </select></label>
        <button className="btn primary" disabled={busy || users === null}>Create account</button>
      </form>
    </details>
  </section>;
}
