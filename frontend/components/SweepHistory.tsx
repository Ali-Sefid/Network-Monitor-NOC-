"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Icon from "@/components/Icon";
import type { Notify } from "@/components/Toast";
import {
  clearScanHistory, compareSweeps, deleteScan, fetchScanDetail, fetchScanHistory, restoreScanHistory,
  type ScanDetail, type ScanRecord, type ScanStatus, type SweepComparison,
} from "@/lib/api";
import { download } from "@/lib/topology";
import { sweepAddressKey } from "@/lib/cidr";

const PREVIEW = 5;
type Filter = "all" | "done" | "issues";

function statusLabel(s: ScanStatus): string {
  if (s === "running") return "Scanning";
  if (s === "done") return "Complete";
  if (s === "cancelled") return "Cancelled";
  if (s === "partial") return "Partial";
  return "Error";
}

function duration(started: number, finished: number | null): string {
  if (finished === null) return "—";
  const s = Math.max(0, finished - started);
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m ${Math.floor(s % 60)}s` : `${Math.floor(m / 60)}h ${m % 60}m`;
}

function clockTime(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function whenLabel(ts: number): string {
  const d = new Date(ts * 1000);
  const now = new Date();
  const day = (x: Date) => `${x.getFullYear()}-${x.getMonth()}-${x.getDate()}`;
  const yesterday = new Date(now.getTime() - 86400000);
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  if (day(d) === day(now)) return `Today ${time}`;
  if (day(d) === day(yesterday)) return `Yesterday ${time}`;
  return `${d.toLocaleDateString([], { month: "short", day: "numeric" })} ${time}`;
}

function exportRun(scan: ScanDetail) {
  const lines = ["ip,hostname,latency_ms"];
  for (const h of scan.hosts) {
    lines.push([h.ip, h.hostname || "", h.latency_ms?.toFixed(2) ?? ""]
      .map((c) => `"${String(c).replace(/"/g, '""')}"`).join(","));
  }
  const stamp = new Date(scan.started_at * 1000).toISOString().slice(0, 16).replace(/[:T]/g, "-");
  download(`sweep-${scan.cidr.replace(/[/:]/g, "_")}-${stamp}.csv`, lines.join("\n"), "text/csv;charset=utf-8");
}

export default function SweepHistory({
  refreshKey, highlightId, busy, notify, onRerun, onLoadSettings,
}: {
  refreshKey: number;
  highlightId: number | null;
  busy: boolean;
  notify: Notify;
  onRerun: (scan: ScanRecord) => void;
  onLoadSettings: (scan: ScanRecord) => void;
}) {
  const [runs, setRuns] = useState<ScanRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState<string | null>(null);
  const [collapsed, setCollapsed] = useState(false);
  const [openId, setOpenId] = useState<number | null>(null);
  const [details, setDetails] = useState<Record<number, ScanDetail>>({});
  const [detailError, setDetailError] = useState<Record<number, string>>({});
  const [pending, setPending] = useState<Set<number>>(new Set());
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [showAll, setShowAll] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [working, setWorking] = useState(false);
  const rowRefs = useRef(new Map<number, HTMLElement>());

  const load = useCallback(async () => {
    try {
      const { scans } = await fetchScanHistory();
      setRuns(scans);
      setFailed(null);
    } catch (e) {
      setFailed(e instanceof Error ? e.message : "Cannot reach the sweep history");
    } finally { setLoading(false); }
  }, []);

  useEffect(() => { load(); }, [load, refreshKey]);

  // A finished sweep lands at the top of the archive — bring it into view so the
  // operator can see where the progress bar went.
  useEffect(() => {
    if (highlightId === null) return;
    setCollapsed(false);
    setShowAll(false);
    setFilter("all");
    setQuery("");
    const t = setTimeout(() => {
      rowRefs.current.get(highlightId)?.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }, 120);
    return () => clearTimeout(t);
  }, [highlightId]);

  const archived = useMemo(() => runs.filter((r) => r.status !== "running"), [runs]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return archived.filter((r) => {
      if (q && !r.cidr.toLowerCase().includes(q)) return false;
      if (filter === "done") return r.status === "done";
      if (filter === "issues") return r.status === "error" || r.status === "cancelled" || r.status === "partial";
      return true;
    });
  }, [archived, query, filter]);

  const shown = showAll ? visible : visible.slice(0, PREVIEW);
  const issues = archived.filter((r) => r.status !== "done").length;

  const toggle = async (id: number) => {
    if (openId === id) { setOpenId(null); return; }
    setOpenId(id);
    if (details[id]) return;
    setPending((ids) => new Set(ids).add(id));
    try {
      const d = await fetchScanDetail(id);
      setDetails((m) => ({ ...m, [id]: d }));
      setDetailError((m) => { const n = { ...m }; delete n[id]; return n; });
    } catch (e) {
      setDetailError((m) => ({ ...m, [id]: e instanceof Error ? e.message : "Could not load this run" }));
    } finally {
      setPending((ids) => { const n = new Set(ids); n.delete(id); return n; });
    }
  };

  const undo = (label: string, count: number, restore: () => Promise<{ restored: number }>) => {
    notify(`Removed ${count} ${label}${count === 1 ? "" : "s"} from history`, "info", {
      label: "Undo",
      onClick: async () => {
        try {
          const { restored } = await restore();
          setDetails({});
          await load();
          notify(`Restored ${restored} sweep${restored === 1 ? "" : "s"}`, "success");
        } catch (e) { notify(e instanceof Error ? e.message : "Undo failed", "error"); }
      },
    });
  };

  const removeRun = async (run: ScanRecord) => {
    setWorking(true);
    try {
      const { scan } = await deleteScan(run.id);
      if (openId === run.id) setOpenId(null);
      setDetails((m) => { const n = { ...m }; delete n[run.id]; return n; });
      await load();
      undo("sweep", 1, () => restoreScanHistory([scan]));
    } catch (e) { notify(e instanceof Error ? e.message : "Could not delete that run", "error"); }
    finally { setWorking(false); }
  };

  const clearAll = async () => {
    setWorking(true);
    try {
      const { scans } = await clearScanHistory();
      setConfirmClear(false); setOpenId(null); setDetails({});
      await load();
      undo("sweep", scans.length, () => restoreScanHistory(scans));
    } catch (e) { notify(e instanceof Error ? e.message : "Could not clear the history", "error"); }
    finally { setWorking(false); }
  };

  return (
    <section className={`sh ${collapsed ? "is-collapsed" : ""}`} aria-label="Sweep history">
      <div className="sh-head">
        <button className="sh-title" onClick={() => { setCollapsed((v) => !v); setConfirmClear(false); }} aria-expanded={!collapsed}>
          <span className="sh-title-ico"><Icon name="clock" size={16} /></span>
          <h3>Sweep history</h3>
          <span className="sh-count">{archived.length}</span>
          <span className={`sh-caret ${collapsed ? "" : "open"}`}><Icon name="chevron-down" size={16} /></span>
        </button>
        <div className="sh-head-tools">
          <button className="btn small ghost" onClick={() => { setLoading(true); load(); }} disabled={loading}
            title="Reload the archive">
            <Icon name="refresh" size={14} />Refresh
          </button>
          {confirmClear ? (
            <>
              <button className="btn small danger" onClick={clearAll} disabled={working || archived.length === 0}>
                <Icon name="trash" size={14} />Confirm clear
              </button>
              <button className="btn small ghost" onClick={() => setConfirmClear(false)} disabled={working}>
                <Icon name="x" size={14} />Cancel
              </button>
            </>
          ) : (
            <button className="btn small ghost" onClick={() => setConfirmClear(true)}
              disabled={working || archived.length === 0}>
              <Icon name="trash" size={14} />Clear history
            </button>
          )}
        </div>
      </div>

      {!collapsed && (
        <div className="sh-body">
          {failed && <div className="sh-note error"><Icon name="alert-triangle" size={14} />{failed}</div>}

          {archived.length > 3 && (
            <div className="sh-filters">
              <label className="search sh-search">
                <Icon name="search" size={15} />
                <input value={query} onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter by range…" aria-label="Filter sweep history by range" />
              </label>
              <div className="seg sh-seg" role="group" aria-label="Filter sweeps by outcome">
                <button className={filter === "all" ? "active" : ""} onClick={() => setFilter("all")}>
                  All {archived.length}
                </button>
                <button className={filter === "done" ? "active" : ""} onClick={() => setFilter("done")}>
                  Complete {archived.length - issues}
                </button>
                <button className={filter === "issues" ? "active" : ""} onClick={() => setFilter("issues")}
                  disabled={issues === 0}>
                  Issues {issues}
                </button>
              </div>
            </div>
          )}

          {loading && archived.length === 0 ? (
            <div className="sh-skeleton" aria-hidden="true">
              <span /><span /><span />
            </div>
          ) : archived.length === 0 ? (
            <div className="sh-empty">
              <span className="sh-empty-ico"><Icon name="radar" size={20} /></span>
              <p>No sweeps archived yet.</p>
              <span>Every finished sweep lands here with its settings and the hosts it found.</span>
            </div>
          ) : visible.length === 0 ? (
            <div className="sh-empty">
              <span className="sh-empty-ico"><Icon name="search" size={20} /></span>
              <p>No sweeps match this filter.</p>
              <button className="btn small ghost" onClick={() => { setQuery(""); setFilter("all"); }}>
                <Icon name="undo" size={14} />Reset filter
              </button>
            </div>
          ) : (
            <div className="sh-list">
              {shown.map((r) => {
                const open = openId === r.id;
                const detail = details[r.id];
                const rate = r.scanned ? Math.round((r.found / r.scanned) * 100) : 0;
                const width = r.total ? Math.max(r.found ? 2 : 0, Math.round((r.found / r.total) * 100)) : 0;
                return (
                  <article key={r.id}
                    ref={(el) => { if (el) rowRefs.current.set(r.id, el); else rowRefs.current.delete(r.id); }}
                    className={`sh-row st-${r.status} ${open ? "is-open" : ""} ${highlightId === r.id ? "is-new" : ""}`}>
                    <div className="sh-line">
                      <button className="sh-summary" onClick={() => toggle(r.id)} aria-expanded={open}
                        aria-label={`Details for the ${r.cidr} sweep`}>
                        <span className="sh-status"><span className="sh-dot" />{statusLabel(r.status)}</span>
                        <span className="sh-cidr">{r.cidr}</span>
                        {highlightId === r.id && <span className="sh-new">New</span>}
                        <span className="sh-when">{whenLabel(r.started_at)}</span>
                        <span className="sh-dur"><Icon name="clock" size={12} />{duration(r.started_at, r.finished_at)}</span>
                        <span className={`sh-caret ${open ? "open" : ""}`}><Icon name="chevron-down" size={15} /></span>
                      </button>
                      <div className="sh-tools">
                        <button className="sh-icon-btn play" onClick={() => onRerun(r)} disabled={busy}
                          title={`Sweep ${r.cidr} again`} aria-label={`Sweep ${r.cidr} again`}>
                          <Icon name="play" size={14} />
                        </button>
                        <button className="sh-icon-btn danger" onClick={() => removeRun(r)} disabled={working}
                          title="Delete this run" aria-label={`Delete the ${r.cidr} run`}>
                          <Icon name="trash" size={14} />
                        </button>
                      </div>
                    </div>

                    <div className="sh-meter">
                      <div className="sh-bar"><span style={{ width: `${width}%` }} /></div>
                      <div className="sh-counts">
                        <b>{r.found}</b> alive
                        <span className="sh-sep">/</span>
                        {r.scanned} of {r.total} probed
                        <span className="sh-sep">·</span>
                        {r.concurrency} at once
                        <span className="sh-sep">·</span>
                        {r.timeout}s timeout
                      </div>
                    </div>

                    {open && (
                      <div className="sh-detail">
                        {pending.has(r.id) && !detail ? (
                          <div className="sh-note"><Icon name="refresh" size={14} />Loading this run…</div>
                        ) : detailError[r.id] ? (
                          <div className="sh-note error"><Icon name="alert-triangle" size={14} />{detailError[r.id]}</div>
                        ) : detail ? (
                          <>
                            <dl className="sh-stats">
                              <div><dt>Started</dt><dd>{clockTime(detail.started_at)}</dd></div>
                              <div><dt>Finished</dt><dd>{detail.finished_at ? clockTime(detail.finished_at) : "—"}</dd></div>
                              <div><dt>Duration</dt><dd>{duration(detail.started_at, detail.finished_at)}</dd></div>
                              <div><dt>Addresses</dt><dd>{detail.total}</dd></div>
                              <div><dt>Probed</dt><dd>{detail.scanned}</dd></div>
                              <div><dt>Alive</dt><dd className="good">{detail.found}</dd></div>
                              <div><dt>Hit rate</dt><dd>{rate}%</dd></div>
                              <div><dt>Run</dt><dd>#{detail.id}</dd></div>
                            </dl>

                            {detail.error && (
                              <div className="sh-note error"><Icon name="alert-triangle" size={14} />{detail.error}</div>
                            )}
                            {detail.status === "done" && (
                              <CompareSweep key={r.id} current={r} runs={archived} />
                            )}

                            <div className="sh-hosts-head">
                              <h4><Icon name="server" size={14} />Hosts found<span className="sh-count">{detail.hosts.length}</span></h4>
                              <div className="sh-hosts-tools">
                                <button className="btn small ghost" onClick={() => onLoadSettings(r)} disabled={busy}>
                                  <Icon name="sliders" size={13} />Load settings
                                </button>
                                <button className="btn small ghost" onClick={() => exportRun(detail)}
                                  disabled={detail.hosts.length === 0}>
                                  <Icon name="download" size={13} />CSV
                                </button>
                                <button className="btn small success" onClick={() => onRerun(r)} disabled={busy}>
                                  <Icon name="play" size={13} />Sweep again
                                </button>
                              </div>
                            </div>

                            {detail.hosts.length === 0 ? (
                              <p className="sh-hosts-empty">
                                {detail.found > 0
                                  ? `${detail.found} host${detail.found === 1 ? "" : "s"} answered, but this run was recorded before hosts were archived. Sweep the range again to capture them.`
                                  : `Nothing answered on this range${detail.status === "cancelled" ? " before the sweep was cancelled" : ""}.`}
                              </p>
                            ) : (
                              <div className="sh-hosts" role="table" aria-label={`Hosts found by the ${detail.cidr} sweep`}>
                                {detail.hosts.map((h) => (
                                  <div key={h.ip} className="sh-host" role="row">
                                    <span className="sh-host-ip">{h.ip}</span>
                                    <span className="sh-host-name">{h.hostname || "—"}</span>
                                    <span className="sh-host-ms">{h.latency_ms != null ? `${h.latency_ms.toFixed(1)} ms` : "—"}</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </>
                        ) : null}
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          )}

          {visible.length > PREVIEW && (
            <button className="sh-more" onClick={() => setShowAll((v) => !v)}>
              <Icon name={showAll ? "arrow-up" : "arrow-down"} size={14} />
              {showAll ? "Show fewer" : `Show all ${visible.length} sweeps`}
            </button>
          )}
        </div>
      )}
    </section>
  );
}

function CompareSweep({ current, runs }: { current: ScanRecord; runs: ScanRecord[] }) {
  const probed = sweepAddressKey(current.cidr);
  const earlier = runs.filter((run) =>
    run.status === "done" && (run.started_at < current.started_at ||
      (run.started_at === current.started_at && run.id < current.id)) &&
    probed && sweepAddressKey(run.cidr) === probed && run.scanned === run.total && run.host_count === run.found);
  const [selected, setSelected] = useState("");
  const [result, setResult] = useState<SweepComparison | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  if (!earlier.length || current.scanned !== current.total || current.host_count !== current.found) return null;

  async function compare() {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setResult(await compareSweeps(Number(selected), current.id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not compare these sweeps.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="sh-comparison" aria-label="Sweep comparison">
      <div className="field">
        <label htmlFor="sweep-earlier">Compare with an earlier sweep</label>
        <select className="select" id="sweep-earlier" value={selected} disabled={busy}
          onChange={(event) => { setSelected(event.target.value); setResult(null); setError(""); }}>
          <option value="">Select a sweep</option>
          {earlier.map((run) => <option key={run.id} value={run.id}>
            {new Date(run.started_at * 1000).toLocaleString()}
          </option>)}
        </select>
      </div>
      <button type="button" className="btn small ghost" disabled={busy || !selected} onClick={compare}>Compare sweeps</button>
      {error && <p role="alert">{error}</p>}
      {result && (
        <div className="sh-change-groups" aria-live="polite">
          {([["new", "New"], ["seen_again", "Seen again"], ["not_seen", "Not seen this run"]] as const).map(([key, label]) => (
            <details key={key}>
              <summary>{label} ({result[key].length})</summary>
              <ul>{result[key].map((host) => <li key={host.ip}>{host.ip}{host.hostname ? ` · ${host.hostname}` : ""}</li>)}</ul>
            </details>
          ))}
        </div>
      )}
    </section>
  );
}
