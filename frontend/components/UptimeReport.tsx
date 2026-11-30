"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Icon, { TYPE_ICON } from "@/components/Icon";
import { fetchUptime, type TargetUptime, type UptimeHour, type UptimeReport as Report } from "@/lib/api";
import { download } from "@/lib/topology";

const WINDOWS = [
  { label: "6h", hours: 6 },
  { label: "24h", hours: 24 },
  { label: "7d", hours: 168 },
  { label: "30d", hours: 720 },
];
const REFRESH_MS = 15000;
const MAX_CELLS = 48;

function fmtDuration(s: number): string {
  if (!s || s <= 0) return "0s";
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = Math.floor(s % 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${sec}s`;
  return `${sec}s`;
}

function fmtPct(p: number | null): string {
  return p == null ? "—" : p.toFixed(3);
}

interface Cell { pct: number | null; samples: number; t: number }

function buildCells(hours: UptimeHour[]): Cell[] {
  if (hours.length <= MAX_CELLS) return hours.map((h) => ({ pct: h.pct, samples: h.samples, t: h.t }));
  const size = Math.ceil(hours.length / MAX_CELLS);
  const cells: Cell[] = [];
  for (let i = 0; i < hours.length; i += size) {
    const grp = hours.slice(i, i + size).filter((h) => h.samples > 0);
    const samples = grp.reduce((s, h) => s + h.samples, 0);
    const weighted = grp.reduce((s, h) => s + (h.pct ?? 0) * h.samples, 0);
    cells.push({ pct: samples ? weighted / samples : null, samples, t: hours[i].t });
  }
  return cells;
}

/** Hours each heatmap cell covers: `buildCells` groups the 7d/30d windows, so a cell
 *  is not one hour there and the legend has to say what it actually is. */
function cellSpan(hours: number): string {
  const size = Math.max(1, Math.ceil(hours / MAX_CELLS));
  return size === 1 ? "one hour" : `${size} hours`;
}

function cellClass(pct: number | null, sla: number): string {
  if (pct == null) return "empty";
  if (pct >= sla) return "met";
  if (pct >= sla - 5) return "warn";
  return "bad";
}

function cellTitle(c: Cell, sla: number): string {
  const when = new Date(c.t * 1000).toLocaleString([], { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  if (c.pct == null) return `${when} · no samples yet`;
  return `${when} · ${c.pct.toFixed(2)}% up · ${c.samples} samples · SLA ${sla}%`;
}

function exportCsv(report: Report) {
  const header = ["target", "type", "uptime_pct", "sla_target_pct", "sla_met", "downtime_seconds", "outages", "longest_outage_seconds", "samples"];
  const lines = [header.join(",")];
  for (const t of report.targets) {
    const row = [t.name, t.type, t.uptime_pct?.toFixed(4) ?? "", String(report.sla_target_pct), String(t.sla_met),
      t.downtime_seconds.toFixed(1), String(t.outages), t.longest_outage_seconds.toFixed(1), String(t.samples)];
    lines.push(row.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(","));
  }
  download(`uptime-${report.hours}h-${new Date().toISOString().slice(0, 10)}.csv`, lines.join("\n"), "text/csv;charset=utf-8");
}

function TargetRow({ t, sla }: { t: TargetUptime; sla: number }) {
  const cells = useMemo(() => buildCells(t.hours), [t.hours]);
  const met = t.sla_met;
  const hasData = t.uptime_pct != null;
  const fill = t.uptime_pct ?? 0;
  return (
    <div className={`up-row t-${t.type} ${hasData ? (met ? "met" : "breached") : "nodata"}`}>
      <div className="up-row-head">
        <span className="up-ico"><Icon name={TYPE_ICON[t.type] ?? "activity"} size={18} /></span>
        <div className="up-id">
          <span className="up-name">{t.name}</span>
          <span className="up-type">{t.type}</span>
        </div>
        <span className="up-pct">{fmtPct(t.uptime_pct)}<small>%</small></span>
        <span className={`badge ${hasData ? (met ? "up" : "down") : "unknown"}`}>
          <span className="bdot" />{hasData ? (met ? "SLA met" : "SLA breached") : "no data"}
        </span>
      </div>

      <div className="up-bar" title={`Availability ${fmtPct(t.uptime_pct)}% vs SLA ${sla}%`}>
        <span className="up-bar-fill" style={{ width: `${fill}%` }} />
        <span className="up-sla-mark" style={{ left: `${sla}%` }} />
      </div>

      <div className="up-heat" role="img" aria-label={`Hourly availability heatmap for ${t.name}`}>
        {cells.map((c, i) => <span key={i} className={`up-cell ${cellClass(c.pct, sla)}`} title={cellTitle(c, sla)} />)}
      </div>

      <div className="up-stats">
        <span><Icon name="clock" size={13} />{fmtDuration(t.downtime_seconds)} down</span>
        <span><Icon name="alert-triangle" size={13} />{t.outages} outage{t.outages === 1 ? "" : "s"}</span>
        <span><Icon name="activity" size={13} />longest {fmtDuration(t.longest_outage_seconds)}</span>
        <span className="up-samples">{t.samples.toLocaleString()} samples</span>
      </div>
    </div>
  );
}

export default function UptimeReport({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [hours, setHours] = useState(24);
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const seq = useRef(0);

  // Switching window re-issues the fetch; a slow older response must not
  // overwrite the newer window's report (or clear its loading state).
  const load = useCallback(async () => {
    const mine = ++seq.current;
    setLoading(true);
    try {
      const r = await fetchUptime(hours);
      if (mine !== seq.current) return;
      setReport(r);
      setError(null);
    } catch (e) {
      if (mine !== seq.current) return;
      setError(e instanceof Error ? e.message : "Cannot load the uptime report");
    } finally {
      if (mine === seq.current) setLoading(false);
    }
  }, [hours]);

  useEffect(() => {
    if (!open) return;
    load();
    const id = setInterval(load, REFRESH_MS);
    return () => clearInterval(id);
  }, [open, load]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const sla = report?.sla_target_pct ?? 99.9;
  const totalOutages = report?.targets.reduce((s, t) => s + t.outages, 0) ?? 0;
  const windowLabel = WINDOWS.find((w) => w.hours === hours)?.label ?? `${hours}h`;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal up-modal" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label="Uptime and SLA report">
        <div className="modal-head">
          <div className="mh-left">
            <span className="mh-ico up-mh-ico"><Icon name="report" size={19} /></span>
            <div>
              <h2>Uptime &amp; SLA</h2>
              <div className="mh-sub">Availability rolled up hourly · last {windowLabel}</div>
            </div>
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" size={18} /></button>
        </div>

        <div className="modal-body">
          <div className="up-toolbar">
            <div className="seg" role="group" aria-label="Reporting window">
              {WINDOWS.map((w) => (
                <button key={w.hours} className={hours === w.hours ? "active" : ""}
                  onClick={() => { if (w.hours !== hours) { setReport(null); setError(null); setHours(w.hours); } }}>{w.label}</button>
              ))}
            </div>
            <span className="up-sla-pill"><Icon name="shield-check" size={14} />SLA target {sla}%</span>
            <div className="up-toolbar-spacer" />
            <button className={`btn ghost small up-refresh ${loading ? "spinning" : ""}`} onClick={load} disabled={loading}>
              <Icon name="refresh" size={15} />Refresh
            </button>
            <button className="btn ghost small" onClick={() => report && exportCsv(report)} disabled={!report || loading}>
              <Icon name="download" size={15} />Export CSV
            </button>
          </div>

          {error && <div className="error-banner"><Icon name="alert-triangle" size={18} />{error}</div>}

          {loading && !report && (
            <div className="up-fleet">
              {Array.from({ length: 4 }).map((_, i) => <div key={i} className="skeleton sk-up-kpi" />)}
            </div>
          )}

          {report && (
            <>
              <div className="up-fleet">
                <div className="up-kpi k-uptime">
                  <span className="k-glow" />
                  <div className="k-label"><Icon name="activity" size={15} />Fleet uptime</div>
                  <div className="k-n">{fmtPct(report.fleet.uptime_pct)}<small>%</small></div>
                  <div className="k-foot">{report.fleet.samples.toLocaleString()} samples · {windowLabel}</div>
                </div>
                <div className="up-kpi k-sla">
                  <span className="k-glow" />
                  <div className="k-label"><Icon name="shield-check" size={15} />Meeting SLA</div>
                  <div className="k-n">{report.fleet.meeting_sla}<small>/{report.fleet.total}</small></div>
                  <div className="k-foot">targets at ≥ {sla}%</div>
                </div>
                <div className="up-kpi k-down">
                  <span className="k-glow" />
                  <div className="k-label"><Icon name="clock" size={15} />Total downtime</div>
                  <div className="k-n">{fmtDuration(report.fleet.downtime_seconds)}</div>
                  <div className="k-foot">across all targets</div>
                </div>
                <div className="up-kpi k-out">
                  <span className="k-glow" />
                  <div className="k-label"><Icon name="alert-triangle" size={15} />Outages</div>
                  <div className="k-n">{totalOutages}</div>
                  <div className="k-foot">up → down transitions</div>
                </div>
              </div>

              <div className="up-legend">
                <span className="li"><span className="sw met" />Met SLA</span>
                <span className="li"><span className="sw warn" />Within 5% of SLA</span>
                <span className="li"><span className="sw bad" />Breached</span>
                <span className="li"><span className="sw empty" />No data yet</span>
                <span className="li up-legend-note"><Icon name="info" size={13} />Each cell ≈ {cellSpan(report.hours)}; history accrues as the monitor runs.</span>
              </div>

              <div className="up-list">
                {report.targets.map((t) => <TargetRow key={t.name} t={t} sla={sla} />)}
                {report.targets.length === 0 && (
                  <div className="empty"><span className="e-ico"><Icon name="report" size={22} /></span>No targets to report on — add some in Manage.</div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}