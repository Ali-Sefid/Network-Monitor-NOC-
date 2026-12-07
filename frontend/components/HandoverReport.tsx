"use client";

import { useEffect, useState } from "react";
import { compareTopologyBaseline, fetchAlerts, fetchTopology, fetchTopologyBaselines, type TopologyBaseline } from "@/lib/api";
import { handoverHtml } from "@/lib/handover";
import { download } from "@/lib/topology";
import type { Notify } from "@/components/Toast";

export default function HandoverReport({ sites, dirty, notify }: { sites: string[]; dirty: boolean; notify: Notify }) {
  const [open, setOpen] = useState(false);
  return <details className="noc-disclosure" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Site handover report</summary>
    {open && <ReportOptions sites={sites} dirty={dirty} notify={notify} />}
  </details>;
}

function ReportOptions({ sites, dirty, notify }: { sites: string[]; dirty: boolean; notify: Notify }) {
  const [site, setSite] = useState("");
  const [baselines, setBaselines] = useState<TopologyBaseline[]>([]);
  const [baseline, setBaseline] = useState("");
  const [loading, setLoading] = useState(true);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    fetchTopologyBaselines().then((rows) => {
      if (active) {
        setBaselines(rows);
        setBaseline(String(rows[0]?.id ?? ""));
      }
    }).catch(() => {
      if (active) setError("Could not load baselines. You can still export a report.");
    }).finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, []);

  async function generate() {
    setPending(true);
    setError("");
    try {
      const [graph, alerts, comparison] = await Promise.all([
        fetchTopology(), fetchAlerts(), baseline ? compareTopologyBaseline(Number(baseline), site || undefined) : null,
      ]);
      const unique = Array.from(new Map([...alerts.recent, ...alerts.active].map((alert) => [alert.id, alert])).values())
        .sort((a, b) => b.ts - a.ts);
      download("noc-handover.html", handoverHtml(graph, unique, comparison, site || undefined), "text/html;charset=utf-8");
      notify("Handover report downloaded", "success");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not generate the handover report.");
    } finally {
      setPending(false);
    }
  }

  return <div className="noc-controls">
    <label className="field">Site<select className="select" value={site} disabled={pending} onChange={(event) => setSite(event.target.value)}>
      <option value="">All sites and unassigned devices</option>
      {sites.map((name) => <option key={name}>{name}</option>)}
    </select></label>
    <label className="field">Baseline<select className="select" value={baseline} disabled={loading || pending}
      onChange={(event) => setBaseline(event.target.value)}>
      <option value="">No baseline</option>
      {baselines.map((row) => <option key={row.id} value={row.id}>{row.name}</option>)}
    </select></label>
    <p className="hint">{dirty ? "Save topology changes to include them in the report." : "Open the downloaded report in a browser to print or save it as PDF."}</p>
    <button className="btn small ghost" disabled={loading || pending || dirty} onClick={generate}>
      {pending ? "Generating…" : "Download handover report"}
    </button>
    {error && <p role="alert" className="form-problem">{error}</p>}
  </div>;
}
