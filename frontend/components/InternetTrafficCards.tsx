"use client";

import { useEffect, useState, type CSSProperties } from "react";
import Link from "next/link";
import { CALENDAR_CATEGORIES, fetchCalendarEntries, type CalendarEntry } from "@/lib/api";

const renewalDate = (value: string) => value
  ? new Date(value).toLocaleDateString(undefined, {timeZone: "UTC", dateStyle: "medium"}) : "No renewal date";

export default function InternetTrafficCards() {
  const [entries, setEntries] = useState<CalendarEntry[]>([]);
  useEffect(() => {
    let current = true;
    let sequence = 0;
    async function load() {
      const request = ++sequence;
      try {
        const rows = await fetchCalendarEntries();
        if (current && request === sequence) {
          setEntries(rows.filter(row => row.pinned && !row.archived));
        }
      } catch { /* Continue showing last known cards while offline. */ }
    }
    void load();
    const timer = setInterval(load, 60000);
    window.addEventListener("aurora-calendar-change", load);
    return () => {current = false; clearInterval(timer); window.removeEventListener("aurora-calendar-change", load);};
  }, []);
  if (!entries.length) return null;
  const internet = entries.filter(row => row.category === "internet");
  const renewals = entries.filter(row => row.category !== "internet")
    .sort((a, b) => (a.expires_on || "").localeCompare(b.expires_on || ""));
  return <>
    {!!internet.length && <section aria-labelledby="internet-traffic">
    <div className="dashboard-section-heading"><h2 id="internet-traffic">Internet traffic</h2></div>
    <div className="internet-traffic-grid">
      {internet.map(row => {
        const pct = row.total_gb && row.remaining_gb != null ? row.remaining_gb / row.total_gb * 100 : null;
        const editHref = `/tools/calendar?edit=${encodeURIComponent(row.id)}`;
        const low = row.remaining_gb != null && row.low_gb != null && row.remaining_gb <= row.low_gb;
        return <article className="panel internet-traffic-card" key={row.id}>
          <div className="internet-traffic-ring" data-low={low}
            style={{"--traffic-fill": `${Math.min(100, pct ?? 0)}%`} as CSSProperties}>
            <div><strong>{row.remaining_gb == null ? "—" : row.remaining_gb.toLocaleString(undefined, {maximumFractionDigits: 2})}</strong>
              <small>GB remaining</small></div>
          </div>
          <div className="internet-traffic-info">
            <h3>{row.name}</h3>
            <p>{row.provider}{pct != null && ` · ${Math.min(100, pct).toLocaleString(undefined, {maximumFractionDigits: 1})}% of ${row.total_gb} GB`}{low && " · Low balance"}</p>
            <p className="hint">Renewal {renewalDate(row.expires_on)}</p>
            {row.checked_on && <p className="hint">Balance checked {new Date(row.checked_on).toLocaleDateString(undefined, {timeZone:"UTC"})}</p>}
            {row.remaining_gb != null && !row.total_gb && <Link className="btn small ghost" href={editHref}>Set plan allowance</Link>}
            {row.auto_refresh && row.refresh_status !== "current" && <Link className="btn small ghost" href={editHref}>
              {row.refresh_status === "failed" ? "Refresh failed · Open Calendar" : "Sign in to TCI again"}
            </Link>}
          </div>
        </article>;
      })}
    </div>
    </section>}
    {!!renewals.length && <section aria-labelledby="dashboard-renewals">
      <div className="dashboard-section-heading"><h2 id="dashboard-renewals">Subscription renewals</h2></div>
      <div className="internet-traffic-grid">
        {renewals.map(row => <article className="panel calendar-renewal-card" key={row.id}>
          <p className="hint">{CALENDAR_CATEGORIES[row.category]}{row.provider && ` · ${row.provider}`}</p>
          <h3>{row.name}</h3>
          <p>Renewal <time dateTime={row.expires_on}>{renewalDate(row.expires_on)}</time></p>
          <Link className="btn small ghost" href={`/tools/calendar?edit=${encodeURIComponent(row.id)}`}>Open in Calendar</Link>
        </article>)}
      </div>
    </section>}
  </>;
}
