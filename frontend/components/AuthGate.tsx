"use client";

import { createContext, useContext, useEffect, useState, type FormEvent, type ReactNode } from "react";
import {
  changeOwnPassword, createFirstAdmin, fetchSession, fetchSetupStatus,
  SESSION_EXPIRED, signIn, signOut, type AuroraAccount,
} from "@/lib/api";

export const roleNames = { admin: "Administrator", operator: "Operator", viewer: "Viewer" } as const;
const SessionContext = createContext<{ account: AuroraAccount; endSession: () => void } | null>(null);

export function useSession() {
  const context = useContext(SessionContext);
  if (!context) throw new Error("A signed-in session is required.");
  return context;
}

export default function AuthGate({ children }: { children: ReactNode }) {
  const [account, setAccount] = useState<AuroraAccount | null>(null);
  const [setupRequired, setSetupRequired] = useState(false);
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState("");
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const request = new AbortController();
    fetchSession(request.signal).then(async session => {
      const required = session ? false : (await fetchSetupStatus(request.signal)).required;
      if (request.signal.aborted) return;
      setSetupRequired(required);
      setAccount(session);
    }).catch((error: unknown) => {
      if (!request.signal.aborted) setProblem(error instanceof Error ? error.message : "Could not check the session.");
    }).finally(() => { if (!request.signal.aborted) setLoading(false); });
    const expired = () => setAccount(null);
    window.addEventListener(SESSION_EXPIRED, expired);
    return () => {
      request.abort();
      window.removeEventListener(SESSION_EXPIRED, expired);
    };
  }, [attempt]);

  function refresh() {
    setLoading(true);
    setProblem("");
    setAttempt(value => value + 1);
  }

  if (account) {
    return <SessionContext.Provider value={{ account, endSession: () => setAccount(null) }}>
      {children}
    </SessionContext.Provider>;
  }
  return <main className="account-entry shell">
    <section className="panel account-panel" aria-labelledby="account-entry-title">
      <h1 id="account-entry-title">{setupRequired ? "Set up Aurora NOC" : "Sign in to Aurora NOC"}</h1>
      {loading ? <p role="status">Checking your session…</p> : problem ? <>
        <p role="alert">{problem}</p>
        <button className="btn" type="button" onClick={refresh}>Retry</button>
      </> : setupRequired ? <SetupForm onSignedIn={session => {
        setSetupRequired(false);
        setAccount(session);
      }} onRefresh={refresh} /> : <LoginForm onSignedIn={setAccount} />}
    </section>
  </main>;
}

function SetupForm({ onSignedIn, onRefresh }: {
  onSignedIn: (account: AuroraAccount) => void;
  onRefresh: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const password = String(values.get("password"));
    if (password !== values.get("confirm-password")) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      onSignedIn(await createFirstAdmin(String(values.get("code")), password));
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Could not create the administrator.");
      const status = await fetchSetupStatus().catch(() => null);
      if (status && !status.required) onRefresh();
    } finally {
      setBusy(false);
    }
  }

  return <form className="account-form" onSubmit={submit}>
    <p>Enter the one-time setup code from your server and choose a password for <strong>admin</strong>.</p>
    <label className="field">Setup code<input className="input" name="code" type="password" autoComplete="one-time-code" maxLength={64} required /></label>
    <label className="field">Password<input className="input" name="password" type="password" autoComplete="new-password" minLength={12} maxLength={256} required /></label>
    <label className="field">Confirm password<input className="input" name="confirm-password" type="password" autoComplete="new-password" minLength={12} maxLength={256} required /></label>
    <p className="hint">Use at least 12 characters.</p>
    {error && <p className="form-problem" role="alert">{error}</p>}
    <button className="btn primary" disabled={busy}>{busy ? "Creating administrator…" : "Create administrator"}</button>
    <details>
      <summary>Where to find the setup code</summary>
      <p>Docker deployment</p>
      <p><code>docker compose exec backend python -m app.auth setup-code</code></p>
      <p>Local development from the backend folder</p>
      <p><code>python -m app.auth setup-code</code></p>
    </details>
  </form>;
}

function LoginForm({ onSignedIn }: { onSignedIn: (account: AuroraAccount) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    setBusy(true);
    setError("");
    try {
      onSignedIn(await signIn(String(values.get("username")), String(values.get("password"))));
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Sign-in failed.");
    } finally {
      setBusy(false);
    }
  }
  return <form className="account-form" onSubmit={submit}>
    <label className="field">Username<input className="input" name="username" autoComplete="username" maxLength={80} required /></label>
    <label className="field">Password<input className="input" name="password" type="password" autoComplete="current-password" maxLength={256} required /></label>
    {error && <p className="form-problem" role="alert">{error}</p>}
    <button className="btn primary" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
  </form>;
}

export function AccountProfile() {
  const { account, endSession } = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function finish(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await action();
      endSession();
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Could not update your account.");
    } finally {
      setBusy(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const password = String(values.get("new-password"));
    if (password !== values.get("confirm-password")) {
      setError("New passwords do not match.");
      return;
    }
    void finish(() => changeOwnPassword(String(values.get("current-password")), password));
  }

  return <section className="panel account-panel" aria-labelledby="account-profile-title">
    <h2 id="account-profile-title">Account</h2>
    <p><strong>{account.username}</strong> · {roleNames[account.role]}</p>
    <button className="btn small" disabled={busy} onClick={() => void finish(signOut)}>Sign out</button>
    <details>
      <summary>Change password</summary>
      <form className="account-form" onSubmit={submit}>
        <label className="field">Current password<input className="input" name="current-password" type="password" autoComplete="current-password" maxLength={256} required /></label>
        <label className="field">New password<input className="input" name="new-password" type="password" autoComplete="new-password" minLength={12} maxLength={256} required /></label>
        <label className="field">Confirm new password<input className="input" name="confirm-password" type="password" autoComplete="new-password" minLength={12} maxLength={256} required /></label>
        <button className="btn primary" disabled={busy}>Change password and sign out</button>
      </form>
    </details>
    {error && <p className="form-problem" role="alert">{error}</p>}
  </section>;
}
