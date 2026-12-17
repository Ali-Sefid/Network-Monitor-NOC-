"use client";

import Link from "next/link";
import { useEffect, useId, useMemo, useRef, useState, type CSSProperties } from "react";
import Icon from "@/components/Icon";
import { fetchUptime, type UptimeReport } from "@/lib/api";

export interface FleetCounts {
  total: number;
  up: number;
  down: number;
  paused: number;
  awaiting: number;
  alerts: number;
  types: number;
}

const HOUR = 3600;
const HOURS = 24 * 7;

function hourlyTotals(report: UptimeReport | null) {
  const result = new Map<number, { samples: number; up: number }>();
  for (const target of report?.targets ?? []) {
    for (const hour of target.hours) {
      if (!hour.samples || hour.pct == null) continue;
      const bucket = result.get(hour.t) ?? { samples: 0, up: 0 };
      bucket.samples += hour.samples;
      bucket.up += hour.samples * hour.pct / 100;
      result.set(hour.t, bucket);
    }
  }
  return result;
}

function aggregate(points: {samples: number; up: number}[]) {
  const total = points.reduce((sum, p) => sum + p.samples, 0);
  return total ? points.reduce((sum, p) => sum + p.up, 0) / total * 100 : null;
}

function percent(value: number | null) {
  return value == null ? "—" : `${value.toLocaleString(undefined, {maximumFractionDigits: 1})}%`;
}

function Ring({value, size = "large"}: {value: number | null; size?: "small" | "large"}) {
  return <div aria-hidden="true" className={`fleet-ring fleet-ring-${size}`}
    style={{"--fleet-pct": `${value ?? 0}%`} as CSSProperties}>
    <strong>{percent(value)}</strong>
  </div>;
}

function MiniBars({values}: {values: number[]}) {
  const highest = Math.max(1, ...values);
  return <span aria-hidden="true" className="fleet-mini-bars">
    {values.map((value, i) => <i key={i} style={{"--mini-fill": `${value / highest * 100}%`} as CSSProperties} />)}
  </span>;
}

// Gauge geometry adapted from Corbel by Code and Chill (MIT).
const ARC = "M30 125 A90 90 0 0 1 210 125";
const TICKS = Array.from({ length: 31 }, (_, i) => {
  const angle = Math.PI - i / 30 * Math.PI;
  const outer = i % 5 === 0 ? 113 : 109;
  // Use stable SVG attributes across browsers and Node's math implementations.
  return { x1: (120 + 104 * Math.cos(angle)).toFixed(3), y1: (125 - 104 * Math.sin(angle)).toFixed(3),
    x2: (120 + outer * Math.cos(angle)).toFixed(3), y2: (125 - outer * Math.sin(angle)).toFixed(3) };
});

function Reachability({counts, onTargets}: {counts: FleetCounts; onTargets: () => void}) {
  const gradient = useId();
  const checked = counts.up + counts.down;
  const value = checked ? counts.up / checked * 100 : null;
  const angle = Math.PI - (value ?? 0) / 100 * Math.PI;
  return <section className="fleet-panel fleet-reachability">
    <h2>Current reachability</h2>
    <div className="fleet-gauge">
      <svg viewBox="0 0 240 136" aria-hidden="true">
        <defs><linearGradient id={gradient}><stop stopColor="var(--fleet-gauge-low)" /><stop offset="1" stopColor="var(--fleet-gauge-high)" /></linearGradient></defs>
        {TICKS.map((tick, i) => <line key={i} {...tick} stroke="currentColor" strokeWidth="1.7" strokeLinecap="round"
          opacity={value != null && i <= Math.round(value * .3) ? .78 : .18} />)}
        <path d={ARC} fill="none" stroke="var(--fleet-gauge-track)" strokeWidth="15" strokeLinecap="round" />
        {value != null && value > 0 && <path d={ARC} pathLength="100" strokeDasharray={`${value} 100`}
          fill="none" stroke={`url(#${gradient})`} strokeWidth="15" strokeLinecap="round" />}
        {value != null && <circle cx={120 + 90 * Math.cos(angle)} cy={125 - 90 * Math.sin(angle)}
          r="7" fill="var(--theme-strong)" stroke="var(--theme-on-strong)" strokeWidth="2.5" />}
      </svg>
      <div className="fleet-gauge-value"><strong>{percent(value)}</strong><small>of checked targets</small></div>
    </div>
    <div className="fleet-gauge-caption">
      <strong>{checked ? `${counts.up} of ${checked} reachable` : "Awaiting checks"}</strong>
      <p>{counts.paused} paused · {counts.awaiting} awaiting a reading</p>
    </div>
    <button className="fleet-text-link" type="button" onClick={onTargets}>Inspect targets <Icon name="arrow-right" size={14} /></button>
  </section>;
}

function FleetSpotlight({counts, onTargets, onAlerts}: {
  counts: FleetCounts; onTargets: () => void; onAlerts: () => void;
}) {
  const track = useRef<HTMLDivElement>(null);
  const [index, setIndex] = useState(0);
  const [auto, setAuto] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);

  useEffect(() => {
    setAuto(!window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }, []);

  function go(next: number, smooth = true) {
    const node = track.current;
    if (!node) return;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    node.scrollTo({left: next * node.clientWidth, behavior: smooth && !reduced ? "smooth" : "instant"});
  }

  useEffect(() => {
    if (!auto || hovered || focused) return;
    const timer = setTimeout(() => go((index + 1) % 3, index !== 2), 8000);
    return () => clearTimeout(timer);
  }, [auto, focused, hovered, index]);

  return <section className="fleet-panel fleet-spotlight" aria-label="Fleet status"
    onMouseEnter={() => setHovered(true)} onMouseLeave={() => setHovered(false)}
    onFocus={() => setFocused(true)} onBlur={event => {
      if (!event.currentTarget.contains(event.relatedTarget)) setFocused(false);
    }}>
    <div className="fleet-spotlight-track" ref={track} tabIndex={0} role="group" aria-label="Scroll through fleet status cards"
      onScroll={event => {
        const node = event.currentTarget;
        if (node.clientWidth) setIndex(Math.min(2, Math.round(node.scrollLeft / node.clientWidth)));
      }}>
      <Reachability counts={counts} onTargets={onTargets} />
      <section className="fleet-panel fleet-reachability fleet-spotlight-stat">
        <h2>Active alerts</h2>
        <strong>{counts.alerts}</strong>
        <p>Alerts that currently need review</p>
        <button className="fleet-text-link" type="button" onClick={onAlerts}>Review alerts <Icon name="arrow-right" size={14} /></button>
      </section>
      <section className="fleet-panel fleet-reachability fleet-spotlight-stat">
        <h2>Monitoring coverage</h2>
        <strong>{counts.up + counts.down}</strong>
        <p>{counts.paused} paused · {counts.awaiting} awaiting a reading</p>
        <button className="fleet-text-link" type="button" onClick={onTargets}>Inspect targets <Icon name="arrow-right" size={14} /></button>
      </section>
    </div>
    <div className="fleet-spotlight-controls">
      <button type="button" aria-label="Previous card" onClick={() => go((index + 2) % 3)}>‹</button>
      <span>{index + 1} of 3</span>
      <button type="button" aria-label="Next card" onClick={() => go((index + 1) % 3)}>›</button>
      <button type="button" onClick={() => setAuto(value => !value)}>{auto ? "Pause rotation" : "Start rotation"}</button>
    </div>
  </section>;
}

type HourlyTotals = ReturnType<typeof hourlyTotals>;

function FleetHistory({report, series, error}: {report: UptimeReport | null; series: HourlyTotals; error: boolean}) {
  const [windowHours, setWindowHours] = useState<24 | 168>(24);
  const [selected, setSelected] = useState<number | null>(null);
  const newest = report ? Math.floor(report.generated_at / HOUR) * HOUR : 0;
  const steps = windowHours === 24 ? 12 : 7;
  const stride = windowHours / steps;
  const groups = Array.from({length: steps}, (_, i) => {
    const start = newest - (windowHours - 1 - i * stride) * HOUR;
    const points = Array.from({length: stride}, (_, offset) => series.get(start + offset * HOUR)).flatMap(p => p ? [p] : []);
    const date = new Date(start * 1000);
    const label = !report ? "" : date.toLocaleString(undefined, windowHours === 24 ? {hour:"numeric"} : {weekday:"short"});
    return {start, value: aggregate(points), label};
  });
  const featured = groups.find(group => group.start === selected) ?? [...groups].reverse().find(group => group.value != null);
  const overall = aggregate([...series.entries()].flatMap(([ts, point]) => ts > newest - windowHours * HOUR ? [point] : []));
  return <section className="fleet-panel fleet-history" aria-labelledby="fleet-history">
    <header className="fleet-panel-head">
      <div><h2 id="fleet-history">Availability history</h2>
        <span className="fleet-muted">{overall == null ? error ? "History unavailable" : "No checks recorded yet" : `${percent(overall)} across recorded checks`}</span></div>
      <div className="fleet-segments" role="group" aria-label="Availability history range">
        {([24, 168] as const).map(hours => <button key={hours} type="button" aria-pressed={hours === windowHours}
          onClick={() => {setWindowHours(hours); setSelected(null);}}>{hours === 24 ? "24h" : "7d"}</button>)}
      </div>
    </header>
    <div className="fleet-chart-scroll">
      <div className="fleet-chart" style={{"--fleet-bars": steps} as CSSProperties}>
        <div className="fleet-chart-grid" aria-hidden="true">{[100, 75, 50, 25, 0].map(tick => <div key={tick}><span>{tick}%</span><i /></div>)}</div>
        <div className="fleet-chart-bars">
          {groups.map((group, i) => {
            const label = group.label || `Interval ${i + 1}`;
            return <div className="fleet-chart-column" key={i}>
              <button type="button" disabled={group.value == null} aria-label={`${label}: ${group.value == null ? "no data" : percent(group.value)}`}
                aria-pressed={featured === group} title={`${label} · ${group.value == null ? "No data" : percent(group.value)}`}
                onClick={() => setSelected(group.start)}>
                <span style={{"--bar-height": `${group.value ?? 0}%`} as CSSProperties} />
              </button>
              <small className={i % 2 !== 0 && windowHours === 24 ? "fleet-hide-narrow" : undefined}>{group.label}</small>
            </div>;
          })}
        </div>
      </div>
    </div>
    <div className="fleet-chart-footer">
      <span>{featured ? `${featured.label} · ${percent(featured.value)} availability` : "Failed checks by time interval"}</span>
      <Link href="/tools/reports">Uptime report <Icon name="arrow-right" size={14} /></Link>
    </div>
  </section>;
}

function ActivityHeatmap({report, series}: {report: UptimeReport | null; series: HourlyTotals}) {
  const days = useMemo(() => {
    if (!report) return [];
    const today = new Date(report.generated_at * 1000);
    const columns = Array.from({length: 7}, (_, i) => {
      const day = new Date(today);
      day.setHours(0, 0, 0, 0);
      day.setDate(day.getDate() - 6 + i);
      return {day, bands: Array.from({length: 4}, () => [] as { samples: number; up: number }[])};
    });
    for (const [ts, point] of series) {
      const sample = new Date(ts * 1000);
      const column = columns.find(({day}) => day.toDateString() === sample.toDateString());
      column?.bands[Math.floor(sample.getHours() / 6)].push(point);
    }
    return columns;
  }, [report, series]);
  return <section className="fleet-panel fleet-heat-panel" aria-labelledby="fleet-activity">
    <header className="fleet-panel-head"><h2 id="fleet-activity">Failed checks by time</h2>
      <span className="fleet-muted">Last 7 days · local time</span></header>
    {days.length ? <table className="fleet-heat">
      <thead><tr><th scope="col">Time</th>{days.map(({day}) =>
        <th key={+day} scope="col" title={day.toLocaleDateString()}>{day.toLocaleDateString(undefined, {weekday:"short"})}</th>
      )}</tr></thead>
      <tbody>{["00–06", "06–12", "12–18", "18–24"].map((label, band) =>
        <tr key={label}><th scope="row">{label}</th>{days.map(({day, bands}) => {
          const availability = aggregate(bands[band]);
          const value = availability == null ? null : Math.max(0, 100 - availability);
          const level = value == null ? 0 : value === 0 ? 1 : value < 5 ? 2 : value < 25 ? 3 : 4;
          return <td key={+day}><span className={`fleet-heat-cell level-${level}`}
            title={value == null ? "No data" : percent(value)}><span className="workspace-sr">{value == null ? "No data" : percent(value)}</span></span></td>;
        })}</tr>
      )}</tbody>
    </table> : <p className="fleet-muted fleet-heat-empty">Waiting for check history.</p>}
    <div className="fleet-heat-key" aria-hidden="true"><span>No data</span><i className="level-0" /><i className="level-1" /><i className="level-2" /><i className="level-3" /><i className="level-4" /><span>25%+ failed</span></div>
  </section>;
}

function FleetComposition({counts, ready}: {counts: FleetCounts; ready: boolean}) {
  const groups = [["Up", counts.up, "var(--fleet-up)"], ["Down", counts.down, "var(--fleet-down)"],
    ["Paused", counts.paused, "var(--fleet-paused)"], ["Awaiting", counts.awaiting, "var(--fleet-awaiting)"]] as const;
  let start = 0;
  const stops = groups.flatMap(([, count, color]) => {
    if (!count || !counts.total) return [];
    const end = start + count / counts.total * 100;
    const segment = `${color} ${start}% ${end}%`;
    start = end;
    return [segment];
  });
  return <section className="fleet-panel" aria-labelledby="fleet-composition">
    <h2 id="fleet-composition">Target distribution</h2>
    <div className="fleet-composition">
      <div>
        <strong className="fleet-composition-total">{ready ? counts.total : "—"}</strong>
        <p className="fleet-muted">Monitored targets</p>
        <dl>{groups.map(([label, count, color]) => <div key={label}>
          <dt><i style={{background:color}} />{label}</dt><dd>{ready ? count : "—"}</dd>
        </div>)}</dl>
      </div>
      <div aria-hidden="true" className="fleet-ring fleet-composition-ring"
        style={stops.length ? {background: `conic-gradient(${stops.join(",")})`} : undefined}>
        <strong>{percent(counts.total ? counts.up / counts.total * 100 : null)}<small>Up</small></strong>
      </div>
    </div>
  </section>;
}

export default function FleetOverview({counts, ready, connected, onFilter, onAlerts}: {
  counts: FleetCounts; ready: boolean; connected: boolean; onFilter: (status: "all" | "up" | "down") => void;
  onAlerts: () => void;
}) {
  const [report, setReport] = useState<UptimeReport | null>(null);
  const [historyFailed, setHistoryFailed] = useState(false);
  useEffect(() => {
    let current = true;
    let timer: ReturnType<typeof setTimeout>;
    async function refresh() {
      try {
        const next = await fetchUptime(HOURS);
        if (current) { setReport(next); setHistoryFailed(false); }
      } catch {
        if (current) setHistoryFailed(true);
      }
      if (current) timer = setTimeout(refresh, 60000);
    }
    if (connected) void refresh();
    return () => {current = false; clearTimeout(timer);};
  }, [connected]);
  const series = useMemo(() => hourlyTotals(report), [report]);
  const downPct = counts.total ? counts.down / counts.total * 100 : null;
  const cards = [
    {label:"Targets", icon:"grid", value:counts.total, note:`${counts.types} monitoring types`, action:"View targets", status:"all",
      visual:<MiniBars values={[counts.up, counts.down, counts.paused, counts.awaiting]} />},
    {label:"Up", icon:"arrow-up", value:counts.up, note:counts.awaiting ? `${counts.awaiting} awaiting first check` : "Reachable", action:"View up targets", status:"up",
      visual:<Ring value={counts.total ? counts.up / counts.total * 100 : null} size="small" />},
    {label:"Down", icon:"arrow-down", value:counts.down, note:counts.down ? "Needs attention" : "No failed targets", action:"View down targets", status:"down",
      visual:<Ring value={downPct} size="small" />},
    {label:"Active alerts", icon:"bell", value:counts.alerts, note:counts.alerts ? "Needs review" : "No active alerts", action:"Review alerts", status:null,
      visual:<MiniBars values={[counts.alerts, counts.down, counts.awaiting]} />},
  ] as const;

  return <div className="fleet-overview">
    <section className="fleet-kpis" aria-label="Fleet overview">
      {cards.map(card => <article className="fleet-kpi" key={card.label}>
        <h2>{card.label} <Icon name={card.icon} size={13} /></h2>
        <div className="fleet-kpi-body"><div className="fleet-kpi-value"><strong>{ready ? card.value.toLocaleString() : "—"}</strong>
          <p>{connected ? card.note : ready ? "Last known" : "Awaiting connection"}</p></div>{card.visual}</div>
        <button className="fleet-text-link" type="button"
          onClick={() => card.status ? onFilter(card.status) : onAlerts()}>{card.action}</button>
      </article>)}
    </section>
    <div className="fleet-middle">
      <FleetSpotlight counts={counts} onTargets={() => onFilter("all")} onAlerts={onAlerts} />
      <FleetHistory report={report} series={series} error={historyFailed} />
    </div>
    <div className="fleet-bottom"><ActivityHeatmap report={report} series={series} /><FleetComposition counts={counts} ready={ready} /></div>
  </div>;
}
