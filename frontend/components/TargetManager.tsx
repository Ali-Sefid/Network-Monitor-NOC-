"use client";

import { useEffect, useState } from "react";
import {
  createTarget, deleteTarget, fetchSettings, updateSettings, updateTarget,
  type RuntimeSettings, type Target, type TargetInput, type TargetType,
} from "@/lib/api";
import Icon, { TYPE_ICON } from "@/components/Icon";
import type { Notify } from "@/components/Toast";

const TYPES: TargetType[] = ["ping", "http", "host", "snmp", "service"];
const BLANK: TargetInput = { name: "", type: "ping", address: "", transport: "pysnmp" };

export default function TargetManager({
  open, onClose, targets, onChanged, notify,
}: { open: boolean; onClose: () => void; targets: Target[]; onChanged: () => void; notify: Notify }) {
  const [tab, setTab] = useState<"targets" | "settings">("targets");
  const [form, setForm] = useState<TargetInput>(BLANK);
  const [editing, setEditing] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [settings, setSettings] = useState<RuntimeSettings | null>(null);

  useEffect(() => {
    if (open && tab === "settings") {
      fetchSettings().then(setSettings).catch(() => setSettings(null));
    }
  }, [open, tab]);

  useEffect(() => {
    if (open) { setTab("targets"); setError(null); }
    else { setForm(BLANK); setEditing(null); setConfirmDelete(null); setError(null); }
  }, [open]);

  if (!open) return null;

  const set = (patch: Partial<TargetInput>) => setForm((f) => ({ ...f, ...patch }));

  const communityStored = Boolean(editing && targets.find((t) => t.name === editing)?.community_set);

  const startEdit = (t: Target) => {
    setEditing(t.name);
    setForm({ name: t.name, type: t.type, address: t.address, transport: t.transport ?? "pysnmp", community: t.community, port: t.port });
    setError(null);
  };

  const save = async () => {
    setBusy(true); setError(null);
    try {
      if (editing) { await updateTarget(editing, form); notify(`Updated “${form.name}”`); }
      else { await createTarget(form); notify(`Added “${form.name}”`); }
      setForm(BLANK); setEditing(null);
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally { setBusy(false); }
  };

  const remove = async (name: string) => {
    const snapshot = targets.find((t) => t.name === name);
    setBusy(true); setError(null);
    try {
      await deleteTarget(name);
      setConfirmDelete(null);
      onChanged();
      notify(`Deleted “${name}”`, "info", snapshot ? {
        label: "Undo",
        onClick: async () => {
          try {
            await createTarget({ name: snapshot.name, type: snapshot.type, address: snapshot.address, transport: snapshot.transport, community: snapshot.community, port: snapshot.port });
            onChanged(); notify(`Restored “${name}”`);
          } catch (e) { notify(e instanceof Error ? e.message : "Restore failed", "error"); }
        },
      } : undefined);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Delete failed");
    } finally { setBusy(false); }
  };

  const saveSettings = async () => {
    if (!settings) return;
    setBusy(true); setError(null);
    try {
      const updated = await updateSettings(settings);
      setSettings(updated);
      onChanged();
      notify("Settings saved — applied live");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally { setBusy(false); }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label="Manage monitor">
        <div className="modal-head">
          <div className="mh-left">
            <span className="mh-ico"><Icon name="sliders" size={19} /></span>
            <div>
              <h2>Manage monitor</h2>
              <div className="mh-sub">Targets and collection settings — applied live</div>
            </div>
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" size={18} /></button>
        </div>

        <div className="tabs">
          <button className={`tab ${tab === "targets" ? "active" : ""}`} onClick={() => setTab("targets")}>
            <Icon name="grid" size={16} /> Targets
          </button>
          <button className={`tab ${tab === "settings" ? "active" : ""}`} onClick={() => setTab("settings")}>
            <Icon name="sliders" size={16} /> Settings
          </button>
        </div>

        {error && <div className="error-banner"><Icon name="alert-triangle" size={18} />{error}</div>}

        {tab === "targets" && (
          <div className="modal-body">
            <div className="mgr-list">
              {targets.map((t) => (
                <div key={t.name} className={`mgr-row t-${t.type}`}>
                  <span className="m-ico"><Icon name={TYPE_ICON[t.type] ?? "activity"} size={17} /></span>
                  <div className="mgr-info">
                    <span className="name">{t.name}</span>
                    <span className="addr">{t.type} · {t.address || "local host"}</span>
                  </div>
                  <div className="mgr-actions">
                    <button className="btn small ghost" onClick={() => startEdit(t)}><Icon name="pencil" size={14} />Edit</button>
                    {confirmDelete === t.name ? (
                      <button className="btn small danger" disabled={busy} onClick={() => remove(t.name)}><Icon name="trash" size={14} />Confirm?</button>
                    ) : (
                      <button className="btn small ghost" onClick={() => setConfirmDelete(t.name)} aria-label={`Delete ${t.name}`}><Icon name="trash" size={14} /></button>
                    )}
                  </div>
                </div>
              ))}
              {targets.length === 0 && (
                <div className="empty"><span className="e-ico"><Icon name="grid" size={22} /></span>No targets yet — add one below.</div>
              )}
            </div>

            <div className="mgr-form">
              <h3><span className="f-ico"><Icon name={editing ? "pencil" : "plus"} size={16} /></span>{editing ? `Edit: ${editing}` : "Add target"}</h3>
              <div className="field">
                <label htmlFor="tm-name">Name</label>
                <input id="tm-name" className="input" value={form.name} onChange={(e) => set({ name: e.target.value })} placeholder="e.g. Office router" />
              </div>
              <div className="form-grid">
                <div className="field">
                  <label htmlFor="tm-type">Type</label>
                  <select id="tm-type" className="select" value={form.type} onChange={(e) => set({ type: e.target.value as TargetType })}>
                    {TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="tm-addr">{form.type === "host" ? "Address (ignored for host)" : form.type === "service" ? "Host / IP" : "Address / IP / URL"}</label>
                  <input id="tm-addr" className="input" value={form.address} onChange={(e) => set({ address: e.target.value })}
                    placeholder={form.type === "http" ? "https://…" : "192.168.1.1"} />
                </div>
              </div>
              {form.type === "service" && (
                <div className="field">
                  <label htmlFor="tm-svc-port">Port</label>
                  <input id="tm-svc-port" className="input" type="number" min={1} max={65535} value={form.port ?? 443}
                    onChange={(e) => set({ port: Number(e.target.value) })} />
                </div>
              )}
              {form.type === "snmp" && (
                <div className="form-grid">
                  <div className="field">
                    <label htmlFor="tm-transport">Transport</label>
                    <select id="tm-transport" className="select" value={form.transport} onChange={(e) => set({ transport: e.target.value as "mock" | "pysnmp" })}>
                      <option value="pysnmp">pysnmp (real)</option>
                      <option value="mock">mock (simulated)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor="tm-port">Port</label>
                    <input id="tm-port" className="input" type="number" value={form.port ?? 161} onChange={(e) => set({ port: Number(e.target.value) })} />
                  </div>
                  <div className="field full">
                    <label htmlFor="tm-community">Community (read-only)</label>
                    <input id="tm-community" className="input" value={form.community ?? ""} onChange={(e) => set({ community: e.target.value })}
                      placeholder={communityStored ? "stored — leave blank to keep" : "public"} autoComplete="off" />
                    {communityStored && (
                      <p className="hint-text"><Icon name="info" size={14} />A community is stored but never sent back to the browser. Leave blank to keep it, or type a new one to replace it.</p>
                    )}
                  </div>
                </div>
              )}
              <div className="form-actions">
                <button className="btn" disabled={busy || !form.name} onClick={save}>
                  <Icon name={editing ? "check" : "plus"} size={16} />{editing ? "Save changes" : "Add target"}
                </button>
                {editing && <button className="btn ghost" onClick={() => { setEditing(null); setForm(BLANK); }}>Cancel</button>}
              </div>
            </div>
          </div>
        )}

        {tab === "settings" && settings && (
          <div className="modal-body">
            <div className="mgr-form">
              <h3><span className="f-ico"><Icon name="sliders" size={16} /></span>Collection &amp; alerting</h3>
              <div className="field">
                <label htmlFor="set-interval">Collection interval (seconds)</label>
                <input id="set-interval" className="input" type="number" min={1} value={settings.interval_seconds}
                  onChange={(e) => setSettings({ ...settings, interval_seconds: Number(e.target.value) })} />
              </div>
              <div className="field">
                <label htmlFor="set-latency">Latency alert threshold (ms)</label>
                <input id="set-latency" className="input" type="number" min={1} value={settings.latency_threshold_ms}
                  onChange={(e) => setSettings({ ...settings, latency_threshold_ms: Number(e.target.value) })} />
              </div>
              <div className="field">
                <label htmlFor="set-down">Failed checks before "down" alert</label>
                <input id="set-down" className="input" type="number" min={1} value={settings.down_after_samples}
                  onChange={(e) => setSettings({ ...settings, down_after_samples: Number(e.target.value) })} />
              </div>
              <div className="field">
                <label htmlFor="set-sla">SLA availability target (%)</label>
                <input id="set-sla" className="input" type="number" min={0.001} max={100} step={0.001} value={settings.sla_target_pct}
                  onChange={(e) => setSettings({ ...settings, sla_target_pct: Number(e.target.value) })} />
              </div>
              <div className="form-actions">
                <button className="btn success" disabled={busy} onClick={saveSettings}><Icon name="check" size={16} />Save settings</button>
              </div>
              <p className="hint-text"><Icon name="info" size={14} />Changes apply live — no restart needed. The SLA target is used by the Reports view.</p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}