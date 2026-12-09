"use client";

import { useEffect, useState } from "react";
import { fetchProbeObservations, type ProbeObservation, type Target } from "@/lib/api";

export default function ProbeLocations({ target }: { target: Target }) {
  const [observations, setObservations] = useState<ProbeObservation[]>([]);
  const [unavailable, setUnavailable] = useState(false);
  useEffect(() => {
    let current = true;
    async function load() {
      try {
        const rows = await fetchProbeObservations(target.name);
        if (current) { setObservations(rows); setUnavailable(false); }
      } catch {
        if (current) setUnavailable(true);
      }
    }
    void load();
    const timer = setInterval(load, 10000);
    return () => { current = false; clearInterval(timer); };
  }, [target.name]);

  if (observations.length < 2 && !unavailable) return null;
  const stamp = (value?: number | null) => value ? new Date(value * 1000).toLocaleString() : "—";
  return <section className="noc-section" aria-label="Monitoring locations">
    <h3>Compare monitoring locations</h3>
    {unavailable && <p role="status">Could not refresh location readings.</p>}
    <div style={{overflowX: "auto"}}><table><thead><tr>
      {["Location", "Status", "Route source IP", "Last check", "Last success", "Latency", "Failure"].map(label => <th key={label} scope="col">{label}</th>)}
    </tr></thead><tbody>{observations.map(row => <tr key={(row.local ? "local:" : "remote:") + row.location}>
      <th scope="row">{row.location}</th><td>{row.local && target.paused ? "Paused" : row.stale ? "Stale" : row.up == null ? "Awaiting report" : row.up ? "Up" : "Down"}</td>
      <td>{row.source_ip ?? "—"}</td><td>{stamp(row.observed_at)}</td><td>{stamp(row.last_success)}</td>
      <td>{row.latency_ms == null ? "—" : row.latency_ms.toFixed(1) + " ms"}</td><td>{row.reason || "—"}</td>
    </tr>)}</tbody></table></div>
  </section>;
}
