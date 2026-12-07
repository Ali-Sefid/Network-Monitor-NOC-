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

  if (!observations.length && !unavailable) return null;
  const local = target.latest;
  const locations: ProbeObservation[] = [{
    location: "This server", up: local?.up ?? null, observed_at: local?.ts ?? null,
    latency_ms: local?.latency_ms ?? null, stale: false,
  }, ...observations];
  return <section className="noc-section" aria-label="Monitoring locations">
    <h3>Monitoring locations</h3>
    {unavailable && <p className="hint" role="status">Could not refresh remote readings.</p>}
    <ul className="noc-reports">
      {locations.map((row, index) => <li key={index === 0 ? "local" : `remote-${row.location}`}>
        <strong>{row.location}</strong>
        <span className={`badge ${row.stale || row.up == null ? "unknown" : row.up ? "up" : "down"}`}>
          {row.stale ? "Stale" : row.up == null ? "Awaiting report" : row.up ? "Up" : "Down"}
        </span>
        {row.latency_ms != null && <span>{row.latency_ms.toFixed(1)} ms</span>}
        {row.observed_at != null && <span className="hint">
          {row.stale && (row.up ? "Last up · " : "Last down · ")}
          {new Date(row.observed_at * 1000).toLocaleString()}
        </span>}
      </li>)}
    </ul>
  </section>;
}
