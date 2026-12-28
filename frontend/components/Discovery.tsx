"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Icon from "@/components/Icon";
import CableMoveHistory from "@/components/CableMoveHistory";
import DiscoveryCoverage from "@/components/DiscoveryCoverage";
import NetworkCensus from "@/components/NetworkCensus";
import NeighborDiscovery from "@/components/NeighborDiscovery";
import Hypervisor from "@/components/Hypervisor";
import IloDiscovery from "@/components/IloDiscovery";
import SavedRanges from "@/components/SavedRanges";
import SweepHistory from "@/components/SweepHistory";
import type { Notify } from "@/components/Toast";
import {
  cancelDeepScan, cancelDiscovery, clearDiscovered, createTarget,
  deleteDiscovered, fetchDiscovery, fetchTopology, restoreDiscovered,
  startDeepScan, startDiscovery, type CensusSnapshot, type DeepScanState,
  type DiscoveredHost, type OpenPort, type ScanRecord, type ScanState, type TopoGraph,
} from "@/lib/api";
import { addresses, cidrProblem, containsAddress, isPrivateCidr, parseCidr } from "@/lib/cidr";
import { download } from "@/lib/topology";

const CONCURRENCY = [8, 16, 24, 48, 64];
const TIMEOUTS = [1, 2, 3];
const TOP_PORTS = [25, 100, 500, 1000];
const TIMINGS = [{ v: 1, label: "T1 · gentle" }, { v: 2, label: "T2 · polite" }, { v: 3, label: "T3 · normal" }];
const DEEP_BUDGETS = [{ v: 0, label: "Auto" }, { v: 300, label: "5 min" }, { v: 900, label: "15 min" },
  { v: 1800, label: "30 min" }, { v: 3600, label: "60 min" }];
type SortKey = "ip" | "latency" | "hostname";
type DeepScope = "range" | "discovered" | "selected";

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

function ipToNum(ip: string): number {
  return ip.split(".").reduce((n, o) => n * 256 + (Number(o) || 0), 0);
}
function fmtBudget(s: number): string {
  return s < 60 ? `${s}s` : `${Math.round(s / 60)}m`;
}
function fmtTime(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}
function fmtElapsed(scan: { started_at: number; finished_at: number | null }): string {
  const end = scan.finished_at ?? Date.now() / 1000;
  const s = Math.max(0, end - scan.started_at);
  return s < 60 ? `${s.toFixed(1)}s` : `${Math.floor(s / 60)}m ${Math.floor(s % 60)}s`;
}
function statusLabel(s: ScanState["status"]): string {
  if (s === "running") return "Scanning";
  if (s === "done") return "Complete";
  if (s === "cancelled") return "Cancelled";
  if (s === "partial") return "Partial";
  return "Error";
}

function exportCsv(hosts: DiscoveredHost[]) {
  const header = ["ip", "hostname", "latency_ms", "os", "open_ports", "monitored", "first_seen", "last_seen"];
  const lines = [header.join(",")];
  for (const h of hosts) {
    const ports = (h.open_ports || []).map((p) => `${p.port}/${p.protocol} ${p.service || ""}`.trim()).join("; ");
    const row = [h.ip, h.hostname || "", h.latency_ms?.toFixed(2) ?? "", h.os_guess || "", ports, String(!!h.monitored),
      new Date(h.first_seen * 1000).toISOString(), new Date(h.last_seen * 1000).toISOString()];
    lines.push(row.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(","));
  }
  download(`discovery-${new Date().toISOString().slice(0, 10)}.csv`, lines.join("\n"), "text/csv;charset=utf-8");
}

function portLabel(p: OpenPort): string {
  return p.service ? `${p.port} · ${p.service}` : `${p.port}/${p.protocol}`;
}

export default function Discovery({
  open, notify, onChanged, onOpenTopology, focusHypervisor,
}: { open: boolean; notify: Notify; onChanged: () => void;
  onOpenTopology: () => void; focusHypervisor?: boolean }) {
  const hypervisorRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (open && focusHypervisor) {
      hypervisorRef.current?.scrollIntoView({ block: "start" });
      hypervisorRef.current?.focus({ preventScroll: true });
    }
  }, [open, focusHypervisor]);
  const [cidr, setCidr] = useState("192.168.1.0/24");
  const [census, setCensus] = useState<CensusSnapshot | null>(null);
  const [allowPublic, setAllowPublic] = useState(false);
  const [concurrency, setConcurrency] = useState(24);
  const [timeout, setTimeoutS] = useState(1);
  const [scan, setScan] = useState<ScanState | null>(null);
  const [hosts, setHosts] = useState<DiscoveredHost[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [hideMonitored, setHideMonitored] = useState(false);
  const [sortBy, setSortBy] = useState<SortKey>("ip");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [confirmClear, setConfirmClear] = useState(false);
  const [deepScan, setDeepScan] = useState<DeepScanState | null>(null);
  const [nmapAvailable, setNmapAvailable] = useState(true);
  const [showDeep, setShowDeep] = useState(false);
  const [topPorts, setTopPorts] = useState(100);
  const [serviceDetection, setServiceDetection] = useState(true);
  const [osDetection, setOsDetection] = useState(false);
  const [timing, setTiming] = useState(3);
  const [mockMode, setMockMode] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [deepScope, setDeepScope] = useState<DeepScope>("range");
  const [deepBudget, setDeepBudget] = useState(0);
  const [mapGraph, setMapGraph] = useState<TopoGraph>({ nodes: [], links: [] });
  const [legacyNeighborQueryRunning, setLegacyNeighborQueryRunning] = useState(false);
  const [legacyNeighborRevision, setLegacyNeighborRevision] = useState("");
  const [historyKey, setHistoryKey] = useState(0);
  const [flashId, setFlashId] = useState<number | null>(null);
  const [newScanId, setNewScanId] = useState<number | null>(null);
  const prevScan = useRef<{ id: number; status: string } | null>(null);

  const loadMap = useCallback(async () => {
    try { setMapGraph(await fetchTopology()); } catch { /* the map is optional context */ }
  }, []);

  useEffect(() => { if (open) loadMap(); }, [open, loadMap]);

  const load = useCallback(async () => {
    try {
      const d = await fetchDiscovery();
      setScan(d.scan);
      setHosts(d.hosts);
      setDeepScan(d.deep_scan);
      setNmapAvailable(d.nmap_available);
      setLegacyNeighborQueryRunning(d.cdp?.status === "running" || d.lldp?.status === "running");
      setLegacyNeighborRevision(`${d.cdp?.finished_at}:${d.lldp?.finished_at}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Cannot reach the discovery API");
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    load();
    const id = setInterval(load, 1000);
    return () => clearInterval(id);
  }, [open, load]);

  useEffect(() => {
    if (open) {
      setError(null); setConfirmClear(false); setSelected(new Set());
      setHistoryKey((k) => k + 1);
    } else {
      prevScan.current = null; setFlashId(null); setNewScanId(null);
    }
  }, [open]);

  // The live card belongs to a sweep in flight. Once it finishes, hold it for a
  // beat so the result is readable, then hand the run over to the archive.
  useEffect(() => {
    if (!open || !scan) return;
    const prev = prevScan.current;
    prevScan.current = { id: scan.id, status: scan.status };
    if (prev?.id === scan.id && prev.status === "running" && scan.status !== "running") {
      setFlashId(scan.id);
      setNewScanId(scan.id);
      setHistoryKey((k) => k + 1);
    }
  }, [open, scan?.id, scan?.status]);

  useEffect(() => {
    if (flashId === null) return;
    const t = setTimeout(() => setFlashId(null), 3400);
    return () => clearTimeout(t);
  }, [flashId]);

  useEffect(() => {
    if (newScanId === null) return;
    const t = setTimeout(() => setNewScanId(null), 10000);
    return () => clearTimeout(t);
  }, [newScanId]);

  // Authorization and target selection are per-range: never let a stale opt-in
  // or a host list belonging to another network carry over.
  useEffect(() => { setAllowPublic(false); setAuthorized(false); setError(null); setDeepScope("range"); }, [cidr]);

  const running = scan?.status === "running";
  const censusRange = parseCidr(cidr)?.network;
  const deepRunning = deepScan?.status === "running";
  const start = async () => {
    setBusy(true); setError(null);
    try {
      const s = await startDiscovery(cidr, concurrency, timeout, allowPublic);
      setScan(s);
      notify(`Sweeping ${s.cidr} · ${s.total} addresses`, "info");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start the sweep");
    } finally { setBusy(false); }
  };

  const cancel = async () => {
    try {
      // A sweep that finished (or was cancelled elsewhere) in the meantime answers
      // null — claiming "cancelled" then would report something that did not happen.
      const s = await cancelDiscovery();
      await load();
      notify(s ? "Sweep cancelled" : "No sweep was running to cancel", "info");
    }
    catch (e) { setError(e instanceof Error ? e.message : "Cancel failed"); }
  };

  const loadSettings = (s: ScanRecord) => {
    setCidr(s.cidr); setConcurrency(s.concurrency); setTimeoutS(s.timeout);
    notify(`Loaded ${s.cidr} · ${s.concurrency} at once · ${s.timeout}s timeout`, "info");
  };

  // Re-running from the archive never inherits a public-range opt-in: the
  // operator has to authorize that network again in the form.
  const rerun = async (s: ScanRecord) => {
    setCidr(s.cidr); setConcurrency(s.concurrency); setTimeoutS(s.timeout);
    setBusy(true);
    try {
      const started = await startDiscovery(s.cidr, s.concurrency, s.timeout, false);
      setScan(started);
      notify(`Sweeping ${started.cidr} · ${started.total} addresses`, "info");
    } catch (e) {
      notify(e instanceof Error ? e.message : "Could not start the sweep", "error");
    } finally { setBusy(false); }
  };

  const discoveredInRange = useMemo(() => hosts.filter((h) => containsAddress(cidr, h.ip)), [hosts, cidr]);
  const selectedInRange = useMemo(
    () => discoveredInRange.filter((h) => selected.has(h.ip)).map((h) => h.ip),
    [discoveredInRange, selected]);
  const deepTargets = deepScope === "discovered" ? discoveredInRange.map((h) => h.ip) : selectedInRange;

  const startDeep = async () => {
    setBusy(true); setError(null);
    try {
      const s = await startDeepScan(cidr, {
        top_ports: topPorts, service_detection: serviceDetection,
        os_detection: osDetection, timing, mock: mockMode, allow_public: allowPublic,
        hosts: deepScope === "range" ? undefined : deepTargets,
        timeout: deepBudget || undefined,
      });
      setDeepScan(s); setShowDeep(true);
      notify(`Deep-scanning ${s.total} host${s.total === 1 ? "" : "s"} on ${s.cidr} · ${s.mode === "mock" ? "mock" : "nmap"} · budget ${fmtBudget(s.timeout)}`, "info");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start the deep scan");
    } finally { setBusy(false); }
  };

  const cancelDeep = async () => {
    try {
      const s = await cancelDeepScan();
      await load();
      notify(s ? "Deep scan cancelled" : "No deep scan was running to cancel", "info");
    }
    catch (e) { setError(e instanceof Error ? e.message : "Cancel failed"); }
  };

  const promote = async (h: DiscoveredHost, silent = false): Promise<boolean> => {
    const name = (h.hostname || h.ip).trim();
    try {
      await createTarget({ name, type: "ping", address: h.ip });
      if (!silent) notify(`Now monitoring “${name}”`);
      return true;
    } catch (e) {
      if (!silent) notify(e instanceof Error ? e.message : `Could not add ${h.ip}`, "error");
      return false;
    }
  };

  const addOne = async (h: DiscoveredHost) => {
    setBusy(true);
    if (await promote(h)) { onChanged(); await load(); }
    setBusy(false);
  };

  const addMany = async (list: DiscoveredHost[]) => {
    if (!list.length) return;
    setBusy(true);
    let added = 0;
    for (const h of list) if (await promote(h, true)) added++;
    onChanged(); await load(); setSelected(new Set()); setBusy(false);
    const msg = added ? `Added ${added} target${added === 1 ? "" : "s"} to monitoring` : "Nothing new to add";
    notify(msg, added ? "success" : "info");
  };

  const removeHost = async (ip: string) => {
    try {
      const { host } = await deleteDiscovered(ip);
      setSelected((s) => { const n = new Set(s); n.delete(ip); return n; });
      await load();
      notify(`Removed ${ip}`, "info", {
        label: "Undo",
        onClick: async () => {
          try {
            const { restored } = await restoreDiscovered([host]);
            await load();
            notify(restored ? `Restored ${ip}` : `${ip} is already back`, restored ? "success" : "info");
          } catch (e) { notify(e instanceof Error ? e.message : "Undo failed", "error"); }
        },
      });
    } catch (e) { setError(e instanceof Error ? e.message : "Delete failed"); }
  };

  const undoClear = (what: string, count: number, restore: () => Promise<{ restored: number }>) => {
    notify(`Cleared ${plural(count, what)}`, "info", {
      label: "Undo",
      onClick: async () => {
        try {
          const { restored } = await restore();
          await load();
          notify(`Restored ${plural(restored, what)}`, "success");
        } catch (e) { notify(e instanceof Error ? e.message : "Undo failed", "error"); }
      },
    });
  };

  const clearAll = async () => {
    setBusy(true);
    try {
      const { hosts: removed } = await clearDiscovered();
      setConfirmClear(false); setSelected(new Set()); await load();
      undoClear("discovered host", removed.length, () => restoreDiscovered(removed));
    } catch (e) { setError(e instanceof Error ? e.message : "Clear failed"); }
    finally { setBusy(false); }
  };

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = hosts.filter((h) => {
      if (hideMonitored && h.monitored) return false;
      if (q && !`${h.ip} ${h.hostname || ""}`.toLowerCase().includes(q)) return false;
      return true;
    });
    list.sort((a, b) => {
      if (sortBy === "latency") return (a.latency_ms ?? 1e9) - (b.latency_ms ?? 1e9) || ipToNum(a.ip) - ipToNum(b.ip);
      if (sortBy === "hostname") return (a.hostname || a.ip).localeCompare(b.hostname || b.ip);
      return ipToNum(a.ip) - ipToNum(b.ip);
    });
    return list;
  }, [hosts, query, hideMonitored, sortBy]);

  const newVisible = visible.filter((h) => !h.monitored);
  const newHosts = hosts.filter((h) => !h.monitored);
  const selectedHosts = hosts.filter((h) => selected.has(h.ip) && !h.monitored);
  const allSelected = newVisible.length > 0 && newVisible.every((h) => selected.has(h.ip));
  const pct = scan && scan.total ? Math.round((scan.scanned / scan.total) * 100) : 0;
  const deepPct = deepScan && deepScan.total ? Math.round((deepScan.scanned / deepScan.total) * 100) : 0;

  const toggle = (ip: string) => setSelected((s) => {
    const n = new Set(s);
    if (n.has(ip)) n.delete(ip); else n.add(ip);
    return n;
  });
  const toggleAll = () => setSelected(allSelected ? new Set() : new Set(newVisible.map((h) => h.ip)));

  if (!open) return null;


  return (
    <div className="workspace-page">
      <div className="modal dis-modal">
        <div className="modal-head">
          <div className="mh-left">
            <span className="mh-ico dis-mh-ico"><Icon name="radar" size={19} /></span>
            <div>
              <h2>Subnet discovery</h2>
              <div className="mh-sub">Ping-sweep an authorized range to find live hosts</div>
            </div>
          </div>
        </div>

        <div className="modal-body">
          {error && <div className="error-banner"><Icon name="alert-triangle" size={18} />{error}</div>}

          <div className="dis-form">
            <div className="field dis-cidr">
              <label htmlFor="dis-cidr">Range — CIDR or start–end</label>
              <div className="dis-cidr-input">
                <Icon name="radar" size={17} />
                <input id="dis-cidr" className="input" value={cidr} onChange={(e) => setCidr(e.target.value)}
                  placeholder="192.168.1.0/24 or 192.168.200.1-10" spellCheck={false} disabled={running}
                  onKeyDown={(e) => { if (e.key === "Enter" && !running) start(); }} />
              </div>
              <SavedRanges current={cidr} disabled={running} onSelect={setCidr} notify={notify} />
              {!isPrivateCidr(cidr) && (
                <label className="dis-deep-auth">
                  <input type="checkbox" checked={allowPublic} onChange={(e) => setAllowPublic(e.target.checked)} disabled={running} />
                  Allow public range — I am authorized to scan it
                </label>
              )}
            </div>
            <div className="dis-knobs">
              <div className="field">
                <label htmlFor="dis-conc">Concurrency</label>
                <select id="dis-conc" className="select" value={concurrency} onChange={(e) => setConcurrency(Number(e.target.value))} disabled={running}>
                  {CONCURRENCY.map((c) => <option key={c} value={c}>{c} at once</option>)}
                </select>
              </div>
              <div className="field">
                <label htmlFor="dis-timeout">Timeout</label>
                <select id="dis-timeout" className="select" value={timeout} onChange={(e) => setTimeoutS(Number(e.target.value))} disabled={running}>
                  {TIMEOUTS.map((t) => <option key={t} value={t}>{t}s per host</option>)}
                </select>
              </div>
              {running ? (
                <button className="btn danger dis-go" onClick={cancel}><Icon name="pause" size={16} />Cancel sweep</button>
              ) : (
                <button className="btn success dis-go" onClick={start} disabled={busy || !cidr.trim()}><Icon name="play" size={16} />Start sweep</button>
              )}
            </div>
            <p className="hint-text"><Icon name="shield-check" size={14} />Only sweep networks you are authorized to scan. One ICMP echo per host, rate-limited — gentle by design.</p>
          </div>

          {scan && (running || flashId === scan.id) && (
            <div className={`dis-progress st-${scan.status} ${running ? "" : "is-finishing"}`}>
              <div className="dis-progress-top">
                <span className={`dis-status ${scan.status}`}>
                  {running && <span className="dis-radar" aria-hidden="true" />}
                  <span className="dot" />{statusLabel(scan.status)}
                </span>
                <span className="dis-cidr-tag"><Icon name="radar" size={13} />{scan.cidr}</span>
                <div className="dis-progress-spacer" />
                <span className="dis-meta"><Icon name="clock" size={13} />{fmtElapsed(scan)}</span>
                <span className="dis-meta found"><Icon name="check-circle" size={13} />{scan.found} alive</span>
              </div>
              <div className="dis-bar"><span style={{ width: `${pct}%` }} /></div>
              <div className="dis-progress-foot">
                <span>{scan.scanned} / {scan.total} probed</span>
                <span>{pct}%</span>
              </div>
              {scan.error && <div className="dis-err"><Icon name="alert-triangle" size={14} />{scan.error}</div>}
              {!running && (
                <div className="dis-filed"><Icon name="check" size={13} />Filed in sweep history below</div>
              )}
            </div>
          )}

          <SweepHistory refreshKey={historyKey} highlightId={newScanId} busy={busy || running}
            notify={notify} onRerun={rerun} onLoadSettings={loadSettings} />

          <div className="dis-results-head">
            <h3><Icon name="grid" size={16} />Discovered hosts<span className="dis-count">{hosts.length}</span></h3>
            <div className="dis-results-actions">
              {selectedHosts.length > 0 && (
                <button className="btn small success" onClick={() => addMany(selectedHosts)} disabled={busy}>
                  <Icon name="plus" size={14} />Add selected ({selectedHosts.length})
                </button>
              )}
              <button className="btn small ghost" onClick={() => addMany(newHosts)} disabled={busy || newHosts.length === 0}>
                <Icon name="plus" size={14} />Add all new ({newHosts.length})
              </button>
              <button className="btn small ghost" onClick={() => exportCsv(hosts)} disabled={hosts.length === 0}>
                <Icon name="download" size={14} />CSV
              </button>
              {confirmClear ? (
                <>
                  <button className="btn small danger" onClick={clearAll} disabled={busy}><Icon name="trash" size={14} />Confirm clear</button>
                  <button className="btn small ghost" onClick={() => setConfirmClear(false)} disabled={busy}><Icon name="x" size={14} />Cancel</button>
                </>
              ) : (
                <button className="btn small ghost" onClick={() => setConfirmClear(true)} disabled={busy || hosts.length === 0}>
                  <Icon name="trash" size={14} />Clear list
                </button>
              )}
            </div>
          </div>

          <div className="dis-toolbar">
            <label className="search dis-search">
              <Icon name="search" size={16} />
              <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter by IP or hostname…" aria-label="Filter hosts" />
            </label>
            <button className={`chip ${hideMonitored ? "active" : ""}`} onClick={() => setHideMonitored((v) => !v)}>
              <Icon name="eye-off" size={13} />Hide monitored
            </button>
            <div className="select-wrap">
              <select value={sortBy} onChange={(e) => setSortBy(e.target.value as SortKey)} aria-label="Sort hosts">
                <option value="ip">Sort: IP</option>
                <option value="hostname">Sort: Hostname</option>
                <option value="latency">Sort: Latency</option>
              </select>
              <span className="chev"><Icon name="chevron-down" size={16} /></span>
            </div>
          </div>

          {hosts.length === 0 ? (
            <div className="empty dis-empty">
              <span className="e-ico"><Icon name="radar" size={22} /></span>
              {running ? "Sweeping the range — live hosts will appear here as they reply." : "No hosts discovered yet. Enter a CIDR or range above and start a sweep."}
            </div>
          ) : (
            <div className="dis-table" role="table" aria-label="Discovered hosts">
              <div className="dis-row dis-head" role="row">
                <span className="dis-cell dis-check">
                  <input type="checkbox" checked={allSelected} onChange={toggleAll} aria-label="Select all new hosts" disabled={newVisible.length === 0} />
                </span>
                <span className="dis-cell dis-ip">IP address</span>
                <span className="dis-cell dis-host">Hostname</span>
                <span className="dis-cell dis-svc">Services / OS</span>
                <span className="dis-cell dis-lat">Latency</span>
                <span className="dis-cell dis-seen">Last seen</span>
                <span className="dis-cell dis-state">State</span>
                <span className="dis-cell dis-act">Actions</span>
              </div>
              <div className="dis-body">
                {visible.map((h) => (
                  <div key={h.ip} className={`dis-row ${h.monitored ? "monitored" : ""} ${selected.has(h.ip) ? "sel" : ""}`} role="row">
                    <span className="dis-cell dis-check">
                      {!h.monitored && <input type="checkbox" checked={selected.has(h.ip)} onChange={() => toggle(h.ip)} aria-label={`Select ${h.ip}`} />}
                    </span>
                    <span className="dis-cell dis-ip mono">{h.ip}</span>
                    <span className="dis-cell dis-host" title={h.hostname || undefined}>{h.hostname || <span className="dis-none">—</span>}</span>
                    <span className="dis-cell dis-svc">
                      {h.open_ports && h.open_ports.length > 0 ? (
                        <span className="dis-svc-wrap">
                          <span className="dis-ports">
                            {h.open_ports.slice(0, 4).map((p) => (
                              <span key={`${p.protocol}-${p.port}`} className="dis-port"
                                title={[p.product, p.version].filter(Boolean).join(" ") || p.service || `${p.port}/${p.protocol}`}>
                                {portLabel(p)}
                              </span>
                            ))}
                            {h.open_ports.length > 4 && <span className="dis-port more">+{h.open_ports.length - 4}</span>}
                          </span>
                          {h.os_guess && <span className="dis-os" title={h.os_guess}><Icon name="cpu" size={11} />{h.os_guess}</span>}
                        </span>
                      ) : h.deep_scanned_at ? (
                        <span className="dis-none">No open ports</span>
                      ) : (
                        <span className="dis-none">—</span>
                      )}
                    </span>
                    <span className="dis-cell dis-lat mono">{h.latency_ms != null ? `${h.latency_ms.toFixed(1)} ms` : "—"}</span>
                    <span className="dis-cell dis-seen mono">{fmtTime(h.last_seen)}</span>
                    <span className="dis-cell dis-state">
                      {h.monitored
                        ? <span className="badge up"><span className="bdot" />Monitored</span>
                        : <span className="dis-new">New</span>}
                    </span>
                    <span className="dis-cell dis-act">
                      {!h.monitored && (
                        <button className="btn small ghost" onClick={() => addOne(h)} disabled={busy} title="Add as a ping target">
                          <Icon name="plus" size={14} />Monitor
                        </button>
                      )}
                      <button className="icon-btn dis-del" onClick={() => removeHost(h.ip)} aria-label={`Remove ${h.ip}`} title="Remove from results">
                        <Icon name="trash" size={14} />
                      </button>
                    </span>
                  </div>
                ))}
                {visible.length === 0 && (
                  <div className="dis-no-match"><Icon name="search" size={16} />No hosts match your filter.</div>
                )}
              </div>
            </div>
          )}

          <NeighborDiscovery notify={notify} graph={mapGraph} onMapChanged={loadMap} onOpenTopology={onOpenTopology} />
          {censusRange && <NetworkCensus key={censusRange} range={censusRange} onSnapshot={setCensus} />}
          {censusRange && <DiscoveryCoverage range={censusRange} sweeping={running} onSelect={setCidr}
            revision={`${historyKey}:${census?.imported_at}:${legacyNeighborRevision}`} />}

          <div className="dis-deep">
            <div className="dis-deep-head">
              <span className="dis-deep-ico"><Icon name="crosshair" size={18} /></span>
              <div className="dis-deep-title">
                <h3>Deep scan <span className="dis-deep-badge">nmap</span></h3>
                <p>Opt-in port, service &amp; OS discovery on the same range</p>
              </div>
              <button className={`chip ${showDeep ? "active" : ""}`} onClick={() => setShowDeep((v) => !v)} aria-expanded={showDeep}>
                <Icon name="sliders" size={13} />{showDeep ? "Hide options" : "Options"}
              </button>
            </div>

            <div className="dis-deep-warn">
              <Icon name="alert-triangle" size={15} />
              <span>Deep scanning actively probes ports and services — more intrusive than a ping sweep. Only scan networks you are authorized to scan.</span>
            </div>

            <div className="dis-deep-scope">
              <span className="dis-scope-label">Targets</span>
              <div className="seg" role="group" aria-label="Deep scan targets">
                <button className={deepScope === "range" ? "active" : ""} onClick={() => setDeepScope("range")} disabled={deepRunning}>
                  Whole range
                </button>
                <button className={deepScope === "discovered" ? "active" : ""} onClick={() => setDeepScope("discovered")}
                  disabled={deepRunning || !discoveredInRange.length}
                  title={discoveredInRange.length ? "Only the hosts the ping sweep found alive" : "Run a ping sweep first"}>
                  Discovered<span className="cnt">{discoveredInRange.length}</span>
                </button>
                <button className={deepScope === "selected" ? "active" : ""} onClick={() => setDeepScope("selected")}
                  disabled={deepRunning || !selectedInRange.length}
                  title={selectedInRange.length ? "Only the hosts ticked in the results table" : "Tick hosts in the results table first"}>
                  Selected<span className="cnt">{selectedInRange.length}</span>
                </button>
              </div>
            </div>
            {deepScope === "range" && discoveredInRange.length > 0 && (
              <p className="hint-text"><Icon name="info" size={14} />The sweep already found {discoveredInRange.length} live host{discoveredInRange.length === 1 ? "" : "s"} in this range. Scanning just those skips dead addresses and repeats no host discovery — much faster.</p>
            )}

            {!nmapAvailable && (
              <div className="dis-deep-fallback">
                <Icon name="info" size={15} />
                <span><strong>nmap is not installed.</strong> Turn on <em>mock mode</em> below to preview the UI, or install nmap from nmap.org to run real scans.</span>
              </div>
            )}

            {showDeep && (
              <>
                <div className="dis-deep-opts">
                  <div className="field">
                    <label htmlFor="deep-ports">Top ports</label>
                    <select id="deep-ports" className="select" value={topPorts} onChange={(e) => setTopPorts(Number(e.target.value))} disabled={deepRunning}>
                      {TOP_PORTS.map((p) => <option key={p} value={p}>{p} ports</option>)}
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor="deep-timing">Timing</label>
                    <select id="deep-timing" className="select" value={timing} onChange={(e) => setTiming(Number(e.target.value))} disabled={deepRunning}>
                      {TIMINGS.map((t) => <option key={t.v} value={t.v}>{t.label}</option>)}
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor="deep-budget">Time budget</label>
                    <select id="deep-budget" className="select" value={deepBudget} onChange={(e) => setDeepBudget(Number(e.target.value))} disabled={deepRunning}>
                      {DEEP_BUDGETS.map((b) => <option key={b.v} value={b.v}>{b.label}</option>)}
                    </select>
                  </div>
                  <label className="dis-deep-check"><input type="checkbox" checked={serviceDetection} onChange={(e) => setServiceDetection(e.target.checked)} disabled={deepRunning} />Service detection <span className="dis-flag">-sV</span></label>
                  <label className="dis-deep-check"><input type="checkbox" checked={osDetection} onChange={(e) => setOsDetection(e.target.checked)} disabled={deepRunning} />OS detection <span className="dis-flag">-O</span></label>
                  <label className="dis-deep-check"><input type="checkbox" checked={mockMode} onChange={(e) => setMockMode(e.target.checked)} disabled={deepRunning} />Mock mode <span className="dis-flag">no nmap needed</span></label>
                </div>
                <p className="hint-text"><Icon name="info" size={14} />Service detection is most of the cost — measured ~11s per host with it, ~0.3s without. Auto sizes the budget to the host count, and each batch is saved as it lands, so cancelling or running out of time keeps whatever finished.</p>
              </>
            )}

            {deepScan && (
              <div className={`dis-progress st-${deepScan.status} dis-deep-progress`}>
                <div className="dis-progress-top">
                  <span className={`dis-status ${deepScan.status}`}>
                    {deepRunning && <span className="dis-radar" aria-hidden="true" />}
                    <span className="dot" />{statusLabel(deepScan.status)}
                  </span>
                  <span className="dis-cidr-tag"><Icon name="crosshair" size={13} />{deepScan.cidr}</span>
                  <span className={`dis-mode ${deepScan.mode}`}>{deepScan.mode === "mock" ? "mock" : "nmap"}</span>
                  <div className="dis-progress-spacer" />
                  <span className="dis-meta"><Icon name="clock" size={13} />{fmtElapsed(deepScan)} / {fmtBudget(deepScan.timeout)}</span>
                  <span className="dis-meta found"><Icon name="check-circle" size={13} />{deepScan.found} enriched</span>
                </div>
                <div className="dis-bar"><span style={{ width: `${deepPct}%` }} /></div>
                <div className="dis-progress-foot">
                  <span>{deepScan.scanned} / {deepScan.total} hosts · {deepScan.scope === "hosts" ? "sweep list" : "whole range"}</span>
                  <span>{deepPct}%</span>
                </div>
                {deepScan.error && <div className="dis-err"><Icon name="alert-triangle" size={14} />{deepScan.error}</div>}
              </div>
            )}

            <div className="dis-deep-foot">
              <label className="dis-deep-auth">
                <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} disabled={deepRunning} />
                I am authorized to scan this network
              </label>
              {deepRunning ? (
                <button className="btn danger" onClick={cancelDeep}><Icon name="pause" size={16} />Cancel deep scan</button>
              ) : (
                <button className="btn success" onClick={startDeep}
                  disabled={busy || !cidr.trim() || !authorized || (!nmapAvailable && !mockMode)
                    || (deepScope !== "range" && !deepTargets.length)}
                  title={!nmapAvailable && !mockMode ? "Install nmap or enable mock mode"
                    : deepScope !== "range" && !deepTargets.length ? "No hosts in this selection" : undefined}>
                  <Icon name="crosshair" size={16} />
                  {deepScope === "range" ? "Run deep scan" : `Deep scan ${deepTargets.length} host${deepTargets.length === 1 ? "" : "s"}`}
                </button>
              )}
            </div>
          </div>

          <div ref={hypervisorRef} tabIndex={-1}>
            <Hypervisor notify={notify} onChanged={onChanged} />
          </div>
          <CableMoveHistory querying={legacyNeighborQueryRunning} />
          <IloDiscovery notify={notify} onChanged={onChanged} />
        </div>
      </div>
    </div>
  );
}
