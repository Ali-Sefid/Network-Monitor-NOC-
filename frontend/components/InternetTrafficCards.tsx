"use client";

import { useEffect, useState, type CSSProperties } from "react";
import { fetchCalendarEntries, type CalendarEntry } from "@/lib/api";

export default function InternetTrafficCards({onOpenCalendar}: {onOpenCalendar: () => void}) {
  const [entries, setEntries] = useState<CalendarEntry[]>([]);
  useEffect(() => {
    let current = true;
    let sequence = 0;
    async function load() {
      const request = ++sequence;
      try {
        const rows = await fetchCalendarEntries();
        if (current && request === sequence) {
          setEntries(rows.filter(row => row.category === "internet" && row.pinned && !row.archived));
        }
      } catch { /* Continue showing last known cards while offline. */ }
    }
    void load();
    const timer = setInterval(load, 60000);
    window.addEventListener("aurora-calendar-change", load);
    return () => {current = false; clearInterval(timer); window.removeEventListener("aurora-calendar-change", load);};
  }, []);
  if (!entries.length) return null;
  return <section aria-labelledby="internet-traffic">
    <div className="dashboard-section-heading"><h2 id="internet-traffic">Internet traffic</h2></div>
    <div className="internet-traffic-grid">
      {entries.map(row => {
        const pct = row.total_gb && row.remaining_gb != null
          ? Math.round(Math.min(100, row.remaining_gb / row.total_gb * 100)) : null;
        const low = row.remaining_gb != null && row.low_gb != null && row.remaining_gb <= row.low_gb;
        return <article className="panel internet-traffic-card" key={row.id}>
          <div className="internet-traffic-ring" data-known={pct != null} data-low={low}
            style={{"--traffic-fill": `${pct ?? 0}%`} as CSSProperties}>
            <div><strong>{row.remaining_gb == null ? "—" : row.remaining_gb.toLocaleString(undefined, {maximumFractionDigits: 2})}</strong>
              <small>GB remaining</small></div>
          </div>
          <div className="internet-traffic-info">
            <h3>{row.name}</h3>
            <p>{row.provider}{pct != null && ` · ${pct}% of ${row.total_gb} GB`}{low && " · Low balance"}</p>
            {row.checked_on && <p className="hint">Balance checked {new Date(row.checked_on).toLocaleDateString(undefined, {timeZone:"UTC"})}</p>}
            {row.auto_refresh && row.refresh_status !== "current" && <button className="btn small ghost" onClick={onOpenCalendar}>
              {row.refresh_status === "failed" ? "Refresh failed · Open Calendar" : "Sign in to TCI again"}
            </button>}
          </div>
        </article>;
      })}
    </div>
  </section>;
}
