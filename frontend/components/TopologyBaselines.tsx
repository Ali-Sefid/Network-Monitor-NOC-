"use client";

import { useEffect, useState } from "react";
import type { Notify } from "@/components/Toast";
import {
  compareTopologyBaseline, fetchTopologyBaselines, saveTopologyBaseline,
  type TopologyBaseline, type TopologyChange, type TopologyComparison,
} from "@/lib/api";
import { download } from "@/lib/topology";

const fieldNames: Record<string, string> = {
  label: "Label", type: "Device type", target: "Target", address: "Address",
  meta: "Device details", inventory: "Inventory", source: "Source", kind: "Link type", speed: "Speed",
};

function describeField(change: TopologyChange, row: Record<string, unknown> | null, field: string) {
  const value = row?.[change.kind === "link" && (field === "source" || field === "target")
    ? `${field}_label` : field];
  if (value == null || value === "") return "—";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

export default function TopologyBaselines({ canSave, dirty, busy, notify }: {
  canSave: boolean; dirty: boolean; busy: boolean; notify: Notify;
}) {
  const [baselines, setBaselines] = useState<TopologyBaseline[]>([]);
  const [name, setName] = useState("");
  const [selected, setSelected] = useState("");
  const [report, setReport] = useState<TopologyComparison | null>(null);
  const [loading, setLoading] = useState(true);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const saveDisabled = loading || !canSave || dirty || busy || pending || !name.trim();

  useEffect(() => {
    let active = true;
    fetchTopologyBaselines().then((rows) => {
      if (!active) return;
      setBaselines(rows);
      setSelected((id) => id || String(rows[0]?.id ?? ""));
    }).catch(() => {
      if (active) setError("Could not load topology baselines.");
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, []);

  async function save() {
    if (saveDisabled) return;
    setPending(true);
    setError("");
    try {
      const row = await saveTopologyBaseline(name.trim());
      setBaselines((rows) => [row, ...rows.filter((item) => item.id !== row.id)]);
      setSelected(String(row.id));
      setName("");
      setReport(null);
      notify(`Saved baseline ${row.name}`, "success");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not save baseline.");
    } finally {
      setPending(false);
    }
  }

  async function compare() {
    setPending(true);
    setError("");
    setReport(null);
    try {
      setReport(await compareTopologyBaseline(Number(selected)));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not compare baseline.");
    } finally {
      setPending(false);
    }
  }

  return (
    <section className="ts-sec topo-baselines" aria-label="Topology baselines">
      <h3 className="ts-head">Baselines</h3>
      <form className="field" onSubmit={(event) => { event.preventDefault(); void save(); }}>
        <label htmlFor="topology-baseline-name">Baseline name</label>
        <input id="topology-baseline-name" className="input" value={name} maxLength={100}
          placeholder="e.g. Office handover" onChange={(event) => setName(event.target.value)} />
        <button className="btn small" disabled={saveDisabled}>
          Save baseline
        </button>
      </form>
      {dirty && <p>Save the map before saving or comparing a baseline.</p>}
      <div className="field">
        <label htmlFor="topology-baseline">Compare with saved map</label>
        <select id="topology-baseline" className="input" value={selected} disabled={pending || !baselines.length}
          onChange={(event) => { setSelected(event.target.value); setReport(null); }}>
          <option value="" disabled>No baseline selected</option>
          {baselines.map((row) => <option key={row.id} value={row.id}>
            {row.name} · {new Date(row.created_at * 1000).toLocaleString()}
          </option>)}
        </select>
        <button className="btn small ghost" disabled={!selected || dirty || busy || pending} onClick={compare}>
          Compare
        </button>
      </div>
      {error && <p role="alert">{error}</p>}
      {report && (
        <div className="topo-baseline-report">
          <p role="status">
            {report.changes.length === 1 ? "1 documented change"
              : report.changes.length ? `${report.changes.length} documented changes` : "No documented changes"}
            {" · "}{new Date(report.compared_at * 1000).toLocaleTimeString()}
          </p>
          {report.changes.length > 0 && (
            <>
              <ul>
                {report.changes.map((change) => {
                  const row = change.after ?? change.before;
                  const label = change.kind === "device" ? String(row?.label)
                    : `${row?.source_label} ↔ ${row?.target_label}${row?.label ? ` (${row.label})` : ""}`;
                  return <li key={`${change.kind}:${row?.id}`}>
                    <strong>{label}</strong>
                    <span className="topo-baseline-action">{change.kind} {change.action}</span>
                    {change.fields.map((field) => <div key={field}>
                      {change.kind === "link" && field === "target" ? "Destination" : fieldNames[field] ?? field}
                      {": "}{describeField(change, change.before, field)} → {describeField(change, change.after, field)}
                    </div>)}
                  </li>;
                })}
              </ul>
              <button className="btn small ghost" onClick={() => {
                download(`topology-changes-${report.baseline.id}.json`, JSON.stringify(report, null, 2), "application/json");
              }}>Export changes (JSON)</button>
            </>
          )}
        </div>
      )}
    </section>
  );
}
