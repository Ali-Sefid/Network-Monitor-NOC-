"use client";

import { useEffect, useState } from "react";
import {
  createWorkspaceBackup, fetchWorkspaceBackups, selectOriginalWorkspace,
  stageWorkspaceRestore, type WorkspaceBackupStatus,
} from "@/lib/api";

export default function WorkspaceBackup() {
  const [status, setStatus] = useState<WorkspaceBackupStatus | null>(null);
  const [selected, setSelected] = useState("");
  const [confirm, setConfirm] = useState<"restore" | "original" | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    fetchWorkspaceBackups(controller.signal).then(setStatus).catch(() => {
      if (!controller.signal.aborted) setError("Could not load workspace backups.");
    });
    return () => controller.abort();
  }, []);

  async function run(action: () => Promise<WorkspaceBackupStatus & { filename?: string }>) {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const next = await action();
      setStatus(next);
      setSelected(current => next.backups.includes(current) ? current : "");
      setConfirm(null);
      if (next.filename) setMessage(`Saved ${next.filename}. Copy it to the other computer’s backup folder.`);
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "The workspace operation failed.");
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel workspace-backup" aria-labelledby="workspace-backup-heading">
    <h2 id="workspace-backup-heading">Workspace backup</h2>
    <p>Move your targets, discovered devices, saved ranges, sweep history, topology map, and baselines to another computer.</p>
    <p className="hint">The file includes device credentials and other data saved in Aurora. Keep it private and restore only backups you trust.</p>
    {status && <>
      <p className="hint">Backup folder on this computer<br/><code>{status.folder}</code></p>
      <div className="ts-btn-row">
        <button type="button" className="btn primary" disabled={busy || !!confirm} onClick={() => void run(createWorkspaceBackup)}>Save workspace backup</button>
        <button type="button" className="btn ghost" disabled={busy || !!confirm} onClick={() => void run(() => fetchWorkspaceBackups())}>Refresh files</button>
      </div>
      <label className="field">Restore a backup
        <select className="input" value={selected} disabled={busy || !!confirm} onChange={event => setSelected(event.target.value)}>
          <option value="">Select a backup file</option>
          {status.backups.map(file => <option key={file}>{file}</option>)}
        </select>
      </label>
      <p className="hint">Copy the .db file into this folder on the destination computer, refresh the list, and select it. Restart the backend after preparing the restore.</p>
      <div className="ts-btn-row">
        <button type="button" className="btn" disabled={!selected || busy || !!confirm} onClick={() => setConfirm("restore")}>Prepare restore</button>
        {!status.original_selected && <button type="button" className="btn ghost" disabled={busy || !!confirm}
          onClick={() => setConfirm("original")}>Use original workspace</button>}
      </div>
      {confirm && <div>
        <p>{confirm === "restore"
          ? <>Switch to a copy of <strong>{selected}</strong> on the next backend restart? Your current database will be kept.</>
          : "Use the original database on the next backend restart?"}</p>
        <div className="ts-btn-row">
          <button type="button" className="btn primary" disabled={busy} onClick={() => void run(
            confirm === "restore" ? () => stageWorkspaceRestore(selected) : selectOriginalWorkspace,
          )}>{confirm === "restore" ? "Confirm restore" : "Confirm switch"}</button>
          <button type="button" className="btn ghost" disabled={busy} onClick={() => setConfirm(null)}>Cancel</button>
        </div>
      </div>}
      <p role="status">{status.restart_required
        ? "Workspace switch prepared. Restart the backend, then refresh this page."
        : status.restored_workspace ? "Using a restored workspace." : "Using the original workspace."}</p>
    </>}
    {!status && !busy && error && <button className="btn ghost" onClick={() => void run(() => fetchWorkspaceBackups())}>Retry</button>}
    {message && <p role="status">{message}</p>}
    {error && <p className="form-problem" role="alert">{error}</p>}
  </section>;
}
