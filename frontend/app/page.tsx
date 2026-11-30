"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import AlertsPanel from "@/components/AlertsPanel";
import BandwidthChart from "@/components/BandwidthChart";
import Discovery from "@/components/Discovery";
import HistoryChart from "@/components/HistoryChart";
import HypervisorFacts from "@/components/HypervisorFacts";
import IloFacts from "@/components/IloFacts";
import Notifications from "@/components/Notifications";
import SnmpExplorer from "@/components/SnmpExplorer";
import TargetCard from "@/components/TargetCard";
import TargetManager from "@/components/TargetManager";
import Topology from "@/components/Topology";
import UptimeReport from "@/components/UptimeReport";
import WarRoom from "@/components/WarRoom";
import Icon from "@/components/Icon";
import { Toasts, useToasts } from "@/components/Toast";
import { useBrowserNotifications } from "@/lib/useBrowserNotifications";
import {
  fetchAlerts, fetchBandwidth, fetchHistory, fetchTargets,
  type Alert, type BandwidthResponse, type Sample, type Target, type TargetType,
} from "@/lib/api";

const POLL_MS = 5000;
const FILTERS: ("all" | TargetType)[] = ["all", "ping", "http", "host", "snmp", "service", "vmware", "ilo"];
const WINDOWS = [15, 60, 360] as const;
type SortKey = "name" | "status" | "latency";

export default function Dashboard() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [active, setActive] = useState<Alert[]>([]);
  const [recent, setRecent] = useState<Alert[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [history, setHistory] = useState<Sample[]>([]);
  const [bandwidth, setBandwidth] = useState<BandwidthResponse | null>(null);
  const [windowMin, setWindowMin] = useState<number>(60);
  const [error, setError] = useState<string | null>(null);
  const [connected, setConnected] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [showManager, setShowManager] = useState(false);
  const [showReport, setShowReport] = useState(false);
  const [showNotify, setShowNotify] = useState(false);
  const [showDiscovery, setShowDiscovery] = useState(false);
  const [showTopology, setShowTopology] = useState(false);
  const [warRoom, setWarRoom] = useState(false);
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<"all" | TargetType>("all");
  const [sortBy, setSortBy] = useState<SortKey>("status");
  const [clock, setClock] = useState<string | null>(null);
  const { toasts, notify, dismiss } = useToasts();
  const browser = useBrowserNotifications(active);
  const refreshSeq = useRef(0);

  const refresh = useCallback(async () => {
    const mine = ++refreshSeq.current;
    try {
      const [t, a] = await Promise.all([fetchTargets(), fetchAlerts()]);
      if (mine !== refreshSeq.current) return;
      setTargets(t);
      setActive(a.active);
      setRecent(a.recent);
      setError(null);
      setConnected(true);
      setSelected((cur) => (cur && t.some((x) => x.name === cur) ? cur : t[0]?.name ?? null));
    } catch (e) {
      if (mine !== refreshSeq.current) return;
      setConnected(false);
      setError(e instanceof Error ? e.message : "Cannot reach the backend API");
    } finally {
      if (mine === refreshSeq.current) setLoaded(true);
    }
  }, []);

  // A delete or rename has to leave local state immediately: waiting for the next
  // poll lets the history interval fire once at a name the backend no longer knows.
  const retarget = useCallback((oldName: string, newName?: string) => {
    refreshSeq.current += 1;
    setTargets((prev) => prev.filter((t) => t.name !== oldName));
    setSelected((cur) => (cur === oldName ? newName ?? null : cur));
  }, []);

  useEffect(() => {
    refresh();
    const id = setInterval(refresh, POLL_MS);
    return () => clearInterval(id);
  }, [refresh]);

  const selectedType = targets.find((t) => t.name === selected)?.type ?? null;

  useEffect(() => {
    if (!selected) { setHistory([]); setBandwidth(null); return; }
    let cancelled = false;
    let seq = 0;
    setHistory([]); setBandwidth(null);
    const load = async () => {
      const mine = ++seq;
      try {
        const h = await fetchHistory(selected, windowMin);
        if (!cancelled && mine === seq) setHistory(h.samples);
      } catch {
        if (!cancelled && mine === seq) setHistory([]);
      }
      if (selectedType === "snmp") {
        try {
          const b = await fetchBandwidth(selected, windowMin);
          if (!cancelled && mine === seq) setBandwidth(b);
        } catch {
          if (!cancelled && mine === seq) setBandwidth(null);
        }
      } else if (!cancelled && mine === seq) {
        setBandwidth(null);
      }
    };
    load();
    const id = setInterval(load, POLL_MS);
    return () => { cancelled = true; clearInterval(id); };
  }, [selected, windowMin, selectedType]);

  useEffect(() => {
    const tick = () => setClock(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }));
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);

  const upCount = targets.filter((t) => t.latest?.up === 1).length;
  const downCount = targets.filter((t) => t.latest && t.latest.up === 0).length;
  const typeCount = new Set(targets.map((t) => t.type)).size;
  const selectedTarget = targets.find((t) => t.name === selected);
  const isHostChart = selectedTarget?.type === "host" || selectedTarget?.type === "snmp" || selectedTarget?.type === "vmware";

  const latencyStats = useMemo(() => {
    const vals = history.map((s) => s.latency_ms).filter((v): v is number => v != null);
    if (vals.length === 0) return null;
    const sum = vals.reduce((a, b) => a + b, 0);
    return { min: Math.min(...vals), avg: sum / vals.length, max: Math.max(...vals) };
  }, [history]);

  const windowLabel = windowMin >= 60 ? `${windowMin / 60}h` : `${windowMin}m`;

  const visibleTargets = useMemo(() => {
    const q = query.trim().toLowerCase();
    const rank = (t: Target) => (!t.latest ? 1 : t.latest.up ? 2 : 0);
    return targets
      .filter((t) => {
        if (typeFilter !== "all" && t.type !== typeFilter) return false;
        if (q && !`${t.name} ${t.address}`.toLowerCase().includes(q)) return false;
        return true;
      })
      .sort((a, b) => {
        if (sortBy === "name") return a.name.localeCompare(b.name);
        if (sortBy === "status") return rank(a) - rank(b) || a.name.localeCompare(b.name);
        return (b.latest?.latency_ms ?? -1) - (a.latest?.latency_ms ?? -1) || a.name.localeCompare(b.name);
      });
  }, [targets, query, typeFilter, sortBy]);

  return (
    <div className="shell">
      <nav className="nav">
        <div className="brand">
          <span className="orb"><Icon name="network" size={22} strokeWidth={2} /></span>
          <div>
            <div className="title">Network Monitor</div>
            <div className="sub">Aurora NOC · reachability, latency &amp; host metrics</div>
          </div>
        </div>
        <div className="nav-spacer" />
        <div className="nav-right">
          <span className={`live-pill ${connected ? "on" : "off"}`}>
            <span className={`dot ${connected ? "" : "err"}`} />
            {connected ? `Live · ${POLL_MS / 1000}s` : "Offline"}
          </span>
          {clock && <span className="clock">{clock}</span>}
          <button className="btn ghost small nt-launch" onClick={() => setShowNotify(true)} title="Notification channels">
            <Icon name="bell-ring" size={15} />Notify
            {active.length > 0 && <span className="nt-badge">{active.length}</span>}
          </button>
          <button className="btn ghost small" onClick={() => setShowDiscovery(true)} title="Ping-sweep a subnet to discover hosts"><Icon name="radar" size={15} />Discover</button>
          <button className="btn ghost small" onClick={() => setShowTopology(true)} title="Interactive topology map"><Icon name="share-2" size={15} />Topology</button>
          <button className="btn ghost small" onClick={() => setShowReport(true)} title="Uptime & SLA report"><Icon name="report" size={15} />Reports</button>
          <button className="btn ghost small wr-launch" onClick={() => setWarRoom(true)} title="Open the wall-display war room"><Icon name="maximize" size={15} />War Room</button>
          <button className="btn" onClick={() => setShowManager(true)}><Icon name="sliders" size={16} />Manage</button>
        </div>
      </nav>

      {error && (
        <div className="error-banner">
          <Icon name="alert-triangle" size={18} />
          Backend unreachable: {error}. Is the API running on port 8000?
        </div>
      )}

      <div className="stats">
        <div className="stat s-targets reveal" style={{ animationDelay: "0ms" }}>
          <span className="glow" />
          <div className="top"><span className="label">Targets</span><span className="ico"><Icon name="grid" size={18} /></span></div>
          <div className="n">{targets.length}</div>
          <div className="foot">{typeCount} type{typeCount === 1 ? "" : "s"} monitored</div>
        </div>
        <div className="stat s-up reveal" style={{ animationDelay: "60ms" }}>
          <span className="glow" />
          <div className="top"><span className="label">Up</span><span className="ico"><Icon name="arrow-up" size={18} /></span></div>
          <div className="n">{upCount}</div>
          <div className="foot">reachable now</div>
        </div>
        <div className="stat s-down reveal" style={{ animationDelay: "120ms" }}>
          <span className="glow" />
          <div className="top"><span className="label">Down</span><span className="ico"><Icon name="arrow-down" size={18} /></span></div>
          <div className="n">{downCount}</div>
          <div className="foot">{downCount > 0 ? "needs attention" : "all healthy"}</div>
        </div>
        <div className="stat s-alert reveal" style={{ animationDelay: "180ms" }}>
          <span className="glow" />
          <div className="top"><span className="label">Active alerts</span><span className="ico"><Icon name="bell" size={18} /></span></div>
          <div className="n">{active.length}</div>
          <div className="foot">{active.length > 0 ? "firing now" : "all clear"}</div>
        </div>
      </div>

      <div className="toolbar reveal" style={{ animationDelay: "120ms" }}>
        <label className="search">
          <Icon name="search" size={17} />
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search targets by name or address…" aria-label="Search targets" />
        </label>
        <div className="chips">
          {FILTERS.map((f) => {
            const n = f === "all" ? targets.length : targets.filter((t) => t.type === f).length;
            return (
              <button key={f} className={`chip ${typeFilter === f ? "active" : ""}`} onClick={() => setTypeFilter(f)}>
                {f === "all" ? "All" : f}<span style={{ opacity: 0.6, marginLeft: 6, fontFamily: "var(--mono)" }}>{n}</span>
              </button>
            );
          })}
        </div>
        <div className="select-wrap">
          <select value={sortBy} onChange={(e) => setSortBy(e.target.value as SortKey)} aria-label="Sort targets">
            <option value="status">Sort: Status</option>
            <option value="name">Sort: Name</option>
            <option value="latency">Sort: Latency</option>
          </select>
          <span className="chev"><Icon name="chevron-down" size={16} /></span>
        </div>
      </div>

      <div className="grid">
        {!loaded && !error
          ? Array.from({ length: 6 }).map((_, i) => <div key={i} className="skeleton sk-card" />)
          : visibleTargets.map((t, i) => (
              <TargetCard key={t.name} target={t} index={i} selected={t.name === selected} onSelect={() => setSelected(t.name)} />
            ))}
        {loaded && targets.length === 0 && !error && (
          <div className="empty" style={{ gridColumn: "1 / -1" }}>
            <span className="e-ico"><Icon name="grid" size={22} /></span>
            No targets configured yet — open <strong>Manage</strong> to add your first one.
          </div>
        )}
        {loaded && targets.length > 0 && visibleTargets.length === 0 && (
          <div className="empty" style={{ gridColumn: "1 / -1" }}>
            <span className="e-ico"><Icon name="search" size={22} /></span>
            No targets match your filters.
            <button className="btn small ghost" onClick={() => { setQuery(""); setTypeFilter("all"); }}>Clear filters</button>
          </div>
        )}
      </div>

      <div className="layout">
        <div className="panel reveal" style={{ animationDelay: "80ms" }}>
          <div className="panel-head">
            <div className="left">
              <span className="p-ico"><Icon name="activity" size={17} /></span>
              <div>
                <h2>{selectedTarget ? selectedTarget.name : "History"}</h2>
                <span className="hint">last {windowLabel} · {selectedTarget?.type === "ilo" ? "temperature / power" : isHostChart ? "CPU / memory %" : "latency (ms)"}</span>
              </div>
            </div>
            <div className="hist-tools">
              <div className="win-seg" role="group" aria-label="Time window">
                {WINDOWS.map((w) => (
                  <button key={w} className={w === windowMin ? "on" : ""} onClick={() => setWindowMin(w)}>
                    {w >= 60 ? `${w / 60}h` : `${w}m`}
                  </button>
                ))}
              </div>
              {selectedTarget && <span className="type-tag"><Icon name="clock" size={12} />{selectedTarget.type}</span>}
            </div>
          </div>
          {selectedType === "snmp" && (
            <>
              <div className="bw-head"><Icon name="share-2" size={14} />Interface throughput</div>
              <BandwidthChart bandwidth={bandwidth} />
              <div className="bw-divider" />
            </>
          )}
          <HistoryChart samples={history} type={selectedTarget?.type ?? "ping"} />
          {selectedTarget?.type === "vmware" && <HypervisorFacts target={selectedTarget} />}
          {selectedTarget?.type === "ilo" && <IloFacts target={selectedTarget} />}
          {!isHostChart && latencyStats && (
            <div className="lat-stats">
              <span><em>min</em>{latencyStats.min.toFixed(1)} ms</span>
              <span><em>avg</em>{latencyStats.avg.toFixed(1)} ms</span>
              <span><em>max</em>{latencyStats.max.toFixed(1)} ms</span>
            </div>
          )}
          {selectedTarget?.type === "snmp" && (
            <SnmpExplorer target={selectedTarget} notify={notify} onChanged={refresh} />
          )}
        </div>
        <AlertsPanel active={active} recent={recent} />
      </div>

      {warRoom && <WarRoom targets={targets} active={active} connected={connected} onExit={() => setWarRoom(false)} />}
      {showTopology && <Topology open={showTopology} onClose={() => setShowTopology(false)} notify={notify} targets={targets} />}
      <Discovery open={showDiscovery} onClose={() => setShowDiscovery(false)} notify={notify} onChanged={refresh}
        onOpenTopology={() => setShowTopology(true)} />
      <UptimeReport open={showReport} onClose={() => setShowReport(false)} />
      <Notifications open={showNotify} onClose={() => setShowNotify(false)} notify={notify} browser={browser} />
      <TargetManager open={showManager} onClose={() => setShowManager(false)} targets={targets} onChanged={refresh} onRetarget={retarget} notify={notify} />
      <Toasts toasts={toasts} onDismiss={dismiss} />
    </div>
  );
}