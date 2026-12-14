"use client";

import { useEffect, useState, type FormEvent } from "react";
import { acknowledgeAlert, createMaintenance, endMaintenance, fetchMaintenance, type Alert, type MaintenanceWindow, type Target } from "@/lib/api";
import Icon, { type IconName } from "@/components/Icon";

function fmt(ts: number): string {
  return new Date(ts * 1000).toLocaleString([], {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

function kindIcon(kind: string): IconName {
  if (kind === "down") return "alert-triangle";
  if (kind === "latency") return "gauge";
  if (kind === "hardware" || kind === "thermal") return "activity";
  return "bell";
}

export default function AlertsPanel({ active, recent, targets, onChanged }: {
  active: Alert[]; recent: Alert[]; targets: Target[]; onChanged: () => Promise<void>;
}) {
  const [view, setView] = useState<"active" | "recent" | "maintenance">("active");
  const [ack, setAck] = useState<number | null>(null);
  const [operator, setOperator] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const items = view === "active" ? active : recent;

  async function confirm(event: FormEvent, id: number) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await acknowledgeAlert(id, operator);
      await onChanged();
      setAck(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not acknowledge the alert.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="panel reveal" style={{ animationDelay: "120ms" }}>
      <div className="panel-head">
        <div className="left">
          <span className="p-ico" style={{ color: "var(--amber)", background: "color-mix(in srgb, var(--amber) 12%, transparent)", borderColor: "color-mix(in srgb, var(--amber) 26%, transparent)" }}>
            <Icon name="bell" size={17} />
          </span>
          <h2>Alerts</h2>
        </div>
        <div className="seg" role="group" aria-label="Alert view">
          <button className={view === "active" ? "active" : ""} aria-pressed={view === "active"} onClick={() => setView("active")}>
            Active<span className="cnt">{active.length}</span>
          </button>
          <button className={view === "recent" ? "active" : ""} aria-pressed={view === "recent"} onClick={() => setView("recent")}>
            Recent<span className="cnt">{recent.length}</span>
          </button>
          <button className={view === "maintenance" ? "active" : ""} aria-pressed={view === "maintenance"} onClick={() => setView("maintenance")}>
            Maintenance
          </button>
        </div>
      </div>

      {view === "maintenance" ? <Maintenance targets={targets} /> : items.length === 0 ? (
        <div className="empty">
          <span className="e-ico" style={{ color: "var(--green)" }}><Icon name="shield-check" size={22} /></span>
          {view === "active" ? "All clear — no active alerts." : "No alerts recorded yet."}
        </div>
      ) : (
        <div className="alerts">
          {items.map((a) => (
            <div key={a.id} className={`alert-item ${a.active ? "active" : ""}`}>
              <div className="msg">{a.message}</div>
              <div className="meta">
                <span className="kind"><Icon name={kindIcon(a.kind)} size={12} />{a.kind}{a.active ? "" : " · resolved"}</span>
                <span className="time">{fmt(a.ts)}</span>
              </div>
              {!!a.notification_muted && <span className="hint">Muted during maintenance</span>}
              {a.acknowledged_at ? <p className="hint">Acknowledged by {a.acknowledged_by} · {fmt(a.acknowledged_at)}</p>
                : !!a.active && (ack === a.id ? (
                  <form className="noc-controls" onSubmit={(event) => confirm(event, a.id)}>
                    <label className="field">Operator name<input className="input" required maxLength={100}
                      value={operator} onChange={(event) => setOperator(event.target.value)} /></label>
                    <button className="btn small primary" disabled={busy || !operator.trim()}>Confirm acknowledgement</button>
                    <button type="button" className="btn small ghost" disabled={busy} onClick={() => setAck(null)}>Cancel</button>
                    {error && <p role="alert">{error}</p>}
                  </form>
                ) : <button className="btn small ghost" onClick={() => { setAck(a.id); setError(""); }}>Acknowledge</button>)}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function Maintenance({ targets }: { targets: Target[] }) {
  const [windows, setWindows] = useState<MaintenanceWindow[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirmId, setConfirmId] = useState<number | null>(null);
  useEffect(() => {
    let active = true;
    const load = () => fetchMaintenance().then((rows) => { if (active) setWindows(rows); })
      .catch(() => { if (active) setError("Could not load maintenance windows."); });
    void load();
    const interval = setInterval(load, 15000);
    return () => { active = false; clearInterval(interval); };
  }, []);

  async function change(action: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await action();
      setWindows(await fetchMaintenance());
      setConfirmId(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update maintenance.");
    } finally {
      setBusy(false);
    }
  }

  function schedule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const start = String(data.get("starts") ?? "");
    void change(async () => {
      await createMaintenance({
        target: String(data.get("target") ?? "") || null,
        starts_at: start ? new Date(start).getTime() / 1000 : Date.now() / 1000,
        ends_at: new Date(String(data.get("ends"))).getTime() / 1000,
        reason: String(data.get("reason")),
      });
      form.reset();
    });
  }

  return <div className="noc-section">
    <p className="hint">Alerts and uptime still record during maintenance. Notifications are muted.</p>
    <form className="noc-controls" onSubmit={schedule}>
      <label className="field">Target<select className="select" name="target">
        <option value="">All targets</option>
        {targets.map((target) => <option key={target.name}>{target.name}</option>)}
      </select></label>
      <label className="field">Starts (blank for now)<input className="input" type="datetime-local" name="starts" /></label>
      <label className="field">Ends<input className="input" type="datetime-local" name="ends" required /></label>
      <label className="field">Reason<input className="input" name="reason" maxLength={300} required /></label>
      <button className="btn small primary" disabled={busy}>Schedule maintenance</button>
    </form>
    {error && <p role="alert" className="form-problem">{error}</p>}
    {windows.length === 0 && <p className="hint">No active or upcoming maintenance.</p>}
    {windows.map((window) => <div key={window.id} className="alert-item">
      <div><strong>{window.target ?? "All targets"}</strong> · {window.reason}</div>
      <p className="hint">{fmt(window.starts_at)} – {fmt(window.ends_at)}</p>
      {confirmId === window.id
        ? <div className="noc-controls">
            <button className="btn small ghost" disabled={busy} onClick={() => change(() => endMaintenance(window.id))}>Confirm end</button>
            <button className="btn small ghost" disabled={busy} onClick={() => setConfirmId(null)}>Keep window</button>
          </div>
        : <button className="btn small ghost" onClick={() => setConfirmId(window.id)}>End window</button>}
    </div>)}
  </div>;
}
