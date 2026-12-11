"use client";

import { useEffect, useState } from "react";
import { fetchSwitchDevices, fetchSwitchPorts, saveSwitchPortNote, watchPort, PORT_ROLES, type PortRole, type SwitchPort } from "@/lib/api";
import type { Notify } from "@/components/Toast";

function speed(bps: number) {
  return bps >= 1e9 ? `${bps / 1e9} Gbps` : `${bps / 1e6} Mbps`;
}

export default function SwitchPortInventory({ notify }: { notify: Notify }) {
  const [open, setOpen] = useState(false);
  return <details className="ts-sec noc-disclosure" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Switch port inventory</summary>
    {open && <PortList notify={notify} />}
  </details>;
}

function PortList({ notify }: { notify: Notify }) {
  const [devices, setDevices] = useState<string[]>([]);
  const [device, setDevice] = useState("");
  const [rows, setRows] = useState<SwitchPort[] | null>(null);
  const [error, setError] = useState("");
  const [edit, setEdit] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const [watchEdit, setWatchEdit] = useState<{key: string; role: PortRole; traffic: boolean} | null>(null);
  const [watchedOnly, setWatchedOnly] = useState(false);
  const [loadingDevices, setLoadingDevices] = useState(true);
  useEffect(() => {
    let current = true;
    fetchSwitchDevices().then((results) => {
      if (current) { setDevices(results); setDevice(results[0] ?? ""); }
    }).catch(() => { if (current) setError("Could not load devices."); })
      .finally(() => { if (current) setLoadingDevices(false); });
    return () => { current = false; };
  }, []);

  useEffect(() => {
    if (!device) return;
    let current = true;
    fetchSwitchPorts(device).then((results) => { if (current) setRows(results); })
      .catch(() => { if (current) setError("Could not load this device’s ports."); });
    return () => { current = false; };
  }, [device]);

  async function save(port: string) {
    setSaving(true);
    setError("");
    try {
      await saveSwitchPortNote(device, port, note);
      setRows((current) => current?.map((row) => row.key === port ? { ...row, note: note.trim() } : row) ?? null);
      setEdit(null);
      notify("Port note saved", "success");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not save port note.");
    } finally {
      setSaving(false);
    }
  }

  async function saveWatch(row: SwitchPort, enabled: boolean) {
    if (!row.monitor_target) return;
    const draft = watchEdit?.key === row.key ? watchEdit : null;
    setSaving(true);
    setError("");
    try {
      await watchPort(device, row.monitor_target, row.key, enabled, draft?.role, draft?.traffic);
      setRows(current => current?.map(port => port.key === row.key ? {
        ...port, watched: enabled, role: enabled ? draft?.role ?? row.role : null,
        traffic_alerts: enabled && (draft?.traffic ?? row.traffic_alerts),
      } : port) ?? null);
      setWatchEdit(null);
      notify(enabled ? "Interface watch saved" : "Interface removed from watchlist", "success");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not update the interface watch.");
    } finally { setSaving(false); }
  }

  return <div className="noc-controls">
    {error && <p role="alert" className="form-problem">{error}</p>}
    {loadingDevices ? <p className="hint" role="status">Loading devices…</p> : !devices.length
      ? <p className="hint">Add an SNMP target or run LLDP or CDP discovery to populate ports.</p>
      : <label className="field">Device<select className="select" disabled={saving} value={device} onChange={(event) => {
          setRows(null); setEdit(null); setWatchEdit(null); setError(""); setDevice(event.target.value);
        }}>{devices.map((address) => <option key={address}>{address}</option>)}</select></label>}
    {device && !rows && !error && <p className="hint" role="status">Loading ports…</p>}
    {rows?.length === 0 && <p className="hint">No interfaces or neighbors have been reported for this device.</p>}
    {rows && rows.length > 0 && <label><input type="checkbox" checked={watchedOnly} onChange={event => setWatchedOnly(event.target.checked)} /> Watched interfaces only</label>}
    {watchedOnly && rows && !rows.some(row => row.watched) && <p className="hint">No watched interfaces on this device.</p>}
    {rows?.filter(row => !watchedOnly || row.watched).map((row) => <details key={row.key} className="noc-port">
      <summary>{row.name} {row.role && <span className="hint">· {row.role} watch</span>} {row.oper_status && <span className="hint">· {row.oper_status}</span>}</summary>
      <div>
        <p className="hint">Reported speed {row.speed_bps == null ? "unavailable" : speed(row.speed_bps)}</p>
        {row.last_seen != null && <p className="hint">Last seen {new Date(row.last_seen * 1000).toLocaleString()}</p>}
        {row.interface_sample_at != null && <p className="hint">Interface reading {new Date(row.interface_sample_at * 1000).toLocaleString()}</p>}
        {row.neighbors.length > 0 && <ul className="noc-report-list">{row.neighbors.map((neighbor, index) =>
          <li key={index}>{neighbor.protocol} · {neighbor.device || neighbor.address} {neighbor.port}
            <div className="hint">{new Date(neighbor.seen_at * 1000).toLocaleString()}</div>
          </li>)}</ul>}
        {row.monitor_target && (watchEdit?.key === row.key ?
          <form className="noc-controls" onSubmit={event => { event.preventDefault(); void saveWatch(row, true); }}>
            <label className="field">Interface type
              <select className="select" value={watchEdit.role} disabled={saving}
                onChange={event => setWatchEdit({...watchEdit, role: event.target.value as PortRole})}>
                {PORT_ROLES.map(role => <option key={role}>{role}</option>)}
              </select>
            </label>
            <label><input type="checkbox" checked={watchEdit.traffic} disabled={saving}
              onChange={event => setWatchEdit({...watchEdit, traffic: event.target.checked})} /> Also alert on high utilization</label>
            <button className="btn small primary" disabled={saving}>{saving ? "Saving…" : "Save watch"}</button>
            <button type="button" className="btn small ghost" disabled={saving} onClick={() => setWatchEdit(null)}>Cancel watch edit</button>
          </form> : <>
            <button className="btn small ghost" disabled={saving} onClick={() =>
              setWatchEdit({key: row.key, role: row.role ?? "WAN", traffic: row.traffic_alerts})}>
              {row.watched ? "Edit interface watch" : "Add to watchlist"}
            </button>
            {row.watched && <button className="btn small ghost" disabled={saving} onClick={() => saveWatch(row, false)}>Remove from watchlist</button>}
          </>)}
        {edit === row.key ? <form className="noc-controls" onSubmit={(event) => { event.preventDefault(); void save(row.key); }}>
          <label className="field">Port note<textarea className="input" rows={3} maxLength={2000}
            value={note} onChange={(event) => setNote(event.target.value)} /></label>
          <button className="btn small primary" disabled={saving}>Save note</button>
          <button type="button" className="btn small ghost" disabled={saving} onClick={() => setEdit(null)}>Cancel</button>
        </form> : <>
          {row.note && <p className="noc-port-note">{row.note}</p>}
          <button className="btn small ghost" disabled={saving} onClick={() => { setEdit(row.key); setNote(row.note); }}>
            {row.note ? "Edit note" : "Add note"}
          </button>
        </>}
      </div>
    </details>)}
  </div>;
}
