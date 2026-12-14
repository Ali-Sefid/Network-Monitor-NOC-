"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import AlertsPanel from "@/components/AlertsPanel";
import ProbeLocations from "@/components/ProbeLocations";
import BandwidthChart from "@/components/BandwidthChart";
import Discovery from "@/components/Discovery";
import HistoryChart from "@/components/HistoryChart";
import HypervisorFacts from "@/components/HypervisorFacts";
import IloFacts from "@/components/IloFacts";
import Notifications from "@/components/Notifications";
import HardwareTimeline from "@/components/HardwareTimeline";
import SnmpExplorer from "@/components/SnmpExplorer";
import TargetCard from "@/components/TargetCard";
import TargetManager from "@/components/TargetManager";
import Topology from "@/components/Topology";
import InternetTrafficCards from "@/components/InternetTrafficCards";
import RenewalCalendar from "@/components/RenewalCalendar";
import UptimeReport from "@/components/UptimeReport";
import WarRoom from "@/components/WarRoom";
import Icon from "@/components/Icon";
import { Toasts, useToasts } from "@/components/Toast";
import { useBrowserNotifications } from "@/lib/useBrowserNotifications";
import { groupTargets, isVm, vmwareSample } from "@/lib/target-groups";
import {
  fetchAlerts, fetchBandwidth, fetchHistory, fetchTargets, setTargetPaused,
  type Alert, type BandwidthResponse, type Sample, type Target, type TargetType,
} from "@/lib/api";

const POLL_MS = 5000;
type TargetFilter = "all" | "vms" | TargetType;
const FILTERS: TargetFilter[] = ["all", "ping", "http", "host", "snmp", "service", "vmware", "vms", "ilo"];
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
  const [showCalendar, setShowCalendar] = useState(false);
  const [showReport, setShowReport] = useState(false);
  const [showNotify, setShowNotify] = useState(false);
  const [showDiscovery, setShowDiscovery] = useState(false);
  const [focusHypervisor, setFocusHypervisor] = useState(false);
  const [editVm, setEditVm] = useState<string | null>(null);
  const [changingMonitoring, setChangingMonitoring] = useState<string | null>(null);
  const [showTopology, setShowTopology] = useState(false);
  const [warRoom, setWarRoom] = useState(false);
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<TargetFilter>("all");
  const [sortBy, setSortBy] = useState<SortKey>("status");
  const { toasts, notify, dismiss } = useToasts();
  const browser = useBrowserNotifications(active);
  const refreshSeq = useRef(0);
  const detailsRef = useRef<HTMLDivElement>(null);
  const historyHeading = useRef<HTMLHeadingElement>(null);
  const focusDetails = useRef(false);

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
    setHistory([]);
    setBandwidth(null);
    if (!selected) return;

    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const load = async () => {
      const historyRequest = fetchHistory(selected, windowMin)
        .then((result) => { if (!cancelled) setHistory(result.samples); })
        .catch(() => { if (!cancelled) setHistory([]); });
      const bandwidthRequest = selectedType === "snmp"
        ? fetchBandwidth(selected, windowMin)
            .then((result) => { if (!cancelled) setBandwidth(result); })
            .catch(() => { if (!cancelled) setBandwidth(null); })
        : undefined;
      await Promise.all([historyRequest, bandwidthRequest]);
      if (!cancelled) timer = setTimeout(load, POLL_MS);
    };
    void load();
    return () => { cancelled = true; clearTimeout(timer); };
  }, [selected, windowMin, selectedType]);

  const upCount = targets.filter((t) => !t.paused && t.latest?.up === 1).length;
  const downCount = targets.filter((t) => !t.paused && t.latest?.up === 0).length;
  const pausedCount = targets.filter((t) => t.paused).length;
  const awaiting = targets.length - upCount - downCount - pausedCount;
  const typeCount = new Set(targets.map((t) => t.type)).size;
  const selectedTarget = targets.find((t) => t.name === selected);
  const hasHypervisorTargets = targets.some((target) => target.type === "vmware");
  const isHostChart = selectedTarget?.type === "host" || selectedTarget?.type === "snmp" || selectedTarget?.type === "vmware";

  useEffect(() => {
    if (!focusDetails.current) return;
    focusDetails.current = false;
    detailsRef.current?.scrollIntoView({ block: "start" });
    historyHeading.current?.focus({ preventScroll: true });
  }, [selected]);

  const latencyStats = useMemo(() => {
    const vals = history.map((s) => s.latency_ms).filter((v): v is number => v != null);
    if (vals.length === 0) return null;
    const sum = vals.reduce((a, b) => a + b, 0);
    return { min: Math.min(...vals), avg: sum / vals.length, max: Math.max(...vals) };
  }, [history]);

  const windowLabel = windowMin >= 60 ? `${windowMin / 60}h` : `${windowMin}m`;

  const groups = useMemo(() => groupTargets(targets), [targets]);
  const visibleTargets = useMemo(() => {
    const q = query.trim().toLowerCase();
    const rank = (t: Target) => (t.paused ? 3 : !t.latest ? 1 : t.latest.up ? 2 : 0);
    const vmHosts = new Map(groups.flatMap((group) => group.vms.map((vm) => [vm.name, group.name] as const)));
    return targets
      .filter((t) => {
        if (typeFilter === "vms" ? !isVm(t) : typeFilter !== "all" && t.type !== typeFilter) return false;
        const vm = isVm(t) ? vmwareSample(t) : undefined;
        if (q && ![t.name, t.address, t.vm_name, t.hypervisor, vmHosts.get(t.name), vm?.guest_hostname, vm?.host, vm?.ip]
          .filter(Boolean).join(" ").toLowerCase().includes(q)) return false;
        return true;
      })
      .sort((a, b) => {
        if (sortBy === "name") return a.name.localeCompare(b.name);
        if (sortBy === "status") return rank(a) - rank(b) || a.name.localeCompare(b.name);
        return (b.latest?.latency_ms ?? -1) - (a.latest?.latency_ms ?? -1) || a.name.localeCompare(b.name);
      });
  }, [targets, groups, query, typeFilter, sortBy]);

  const visibleGroups = useMemo(() => {
    const position = new Map(visibleTargets.map((target, index) => [target.name, index]));
    const order = (target: Target) => position.get(target.name) ?? Infinity;
    return groups.flatMap((group) => {
      const vms = group.vms.filter((vm) => position.has(vm.name)).sort((a, b) => order(a) - order(b));
      const rank = Math.min(group.target ? order(group.target) : Infinity, vms.length ? order(vms[0]) : Infinity);
      return Number.isFinite(rank) ? [{ group, vms, rank }] : [];
    }).sort((a, b) => a.rank - b.rank);
  }, [groups, visibleTargets]);

  function selectTarget(target: Target) {
    if (target.name === selected) {
      if (isVm(target)) {
        detailsRef.current?.scrollIntoView({ block: "start" });
        historyHeading.current?.focus({ preventScroll: true });
      }
      return;
    }
    focusDetails.current = isVm(target);
    setHistory([]);
    setBandwidth(null);
    setSelected(target.name);
  }

  async function toggleMonitoring(target: Target) {
    setChangingMonitoring(target.name);
    try {
      const result = await setTargetPaused(target.name, !target.paused);
      refreshSeq.current += 1;
      setTargets((current) => current.map((t) => t.name === target.name ? { ...t, paused: result.paused } : t));
      notify(result.paused ? `Paused monitoring for ${target.name}` : `Resumed monitoring for ${target.name}`, "success");
      void refresh();
    } catch (e) {
      notify(e instanceof Error ? e.message : "Could not change monitoring status", "error");
    } finally {
      setChangingMonitoring(null);
    }
  }

  return (
    <main className="shell dashboard-shell">
      <header className="nav dashboard-header">
        <div className="dashboard-identity">
          <div className="brand">
            <span className="orb"><Icon name="network" size={22} strokeWidth={2} /></span>
            <div>
              <h1 className="title">Aurora NOC</h1>
              <div className="sub">Network Monitor</div>
            </div>
          </div>
          <div className="dashboard-connection">
            <span role="status" className={`live-pill ${connected ? "on" : loaded ? "off" : ""}`}>
              {loaded && <span className={`dot ${connected ? "" : "err"}`} aria-hidden="true" />}
              {connected ? `Live · ${POLL_MS / 1000}s` : loaded ? "Offline" : "Connecting"}
            </span>
            <DashboardClock />
          </div>
        </div>
        <nav className="nav-right dashboard-actions" aria-label="Dashboard tools">
          <button className="btn ghost small nt-launch" onClick={() => setShowNotify(true)} title="Notification channels">
            <Icon name="bell-ring" size={15} />Notifications
            {active.length > 0 && <span className="nt-badge">{active.length}</span>}
          </button>
          <button className="btn ghost small" onClick={() => setShowDiscovery(true)} title="Ping-sweep a subnet to discover hosts"><Icon name="radar" size={15} />Discover</button>
          <button className="btn ghost small" onClick={() => setShowTopology(true)} title="Interactive topology map"><Icon name="share-2" size={15} />Topology</button>
          <button className="btn ghost small" onClick={() => setShowReport(true)} title="Uptime & SLA report"><Icon name="report" size={15} />Reports</button>
          <button className="btn ghost small" onClick={() => setShowCalendar(true)}><Icon name="clock" size={15} />Calendar</button>
          <button className="btn ghost small wr-launch" onClick={() => setWarRoom(true)} title="Open the wall-display war room"><Icon name="maximize" size={15} />War Room</button>
          <button className="btn" onClick={() => setShowManager(true)}><Icon name="sliders" size={16} />Manage</button>
        </nav>
      </header>

      {error && (
        <div className="error-banner" role="alert">
          <Icon name="alert-triangle" size={18} />
          Could not refresh monitoring data. {error}
        </div>
      )}

      <InternetTrafficCards onOpenCalendar={() => setShowCalendar(true)} />
      <section className="stats" aria-label="Fleet overview">
        <div className="stat s-targets reveal" style={{ animationDelay: "0ms" }}>
          <span className="glow" />
          <div className="top"><span className="label">Targets</span><span className="ico"><Icon name="grid" size={18} /></span></div>
          <div className="n">{connected || targets.length > 0 ? targets.length : "—"}</div>
          <div className="foot">{!connected ? "Last known inventory" : pausedCount ? `${pausedCount} paused` : `${typeCount} monitored ${typeCount === 1 ? "type" : "types"}`}</div>
        </div>
        <div className="stat s-up reveal" style={{ animationDelay: "60ms" }}>
          <span className="glow" />
          <div className="top"><span className="label">Up</span><span className="ico"><Icon name="arrow-up" size={18} /></span></div>
          <div className="n">{connected || targets.length > 0 ? upCount : "—"}</div>
          <div className="foot">{!connected ? "Last known status" : awaiting > 0 ? `${awaiting} awaiting first check` : "Reachable"}</div>
        </div>
        <div className="stat s-down reveal" style={{ animationDelay: "120ms" }}>
          <span className="glow" />
          <div className="top"><span className="label">Down</span><span className="ico"><Icon name="arrow-down" size={18} /></span></div>
          <div className="n">{connected || targets.length > 0 ? downCount : "—"}</div>
          <div className="foot">{!connected ? "Last known status" : downCount > 0 ? "Needs attention" : "No failed targets"}</div>
        </div>
        <div className="stat s-alert reveal" style={{ animationDelay: "180ms" }}>
          <span className="glow" />
          <div className="top"><span className="label">Active alerts</span><span className="ico"><Icon name="bell" size={18} /></span></div>
          <div className="n">{connected || targets.length > 0 ? active.length : "—"}</div>
          <div className="foot">{!connected ? "Last known alerts" : active.length > 0 ? "Needs review" : "No active alerts"}</div>
        </div>
      </section>

      {targets.length > 0 && (
        <section aria-labelledby="dashboard-targets">
          <div className="dashboard-section-heading">
            <h2 id="dashboard-targets">Monitored targets</h2>
            <span>{visibleTargets.length} of {targets.length}</span>
            {hasHypervisorTargets && (
              <button className="btn ghost small" onClick={() => { setFocusHypervisor(true); setShowDiscovery(true); }}>
                <Icon name="server" size={15} />Manage VMs
              </button>
            )}
          </div>
          <div className="toolbar reveal" style={{ animationDelay: "120ms" }}>
            <label className="search">
              <Icon name="search" size={17} />
              <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search targets by name or address…" aria-label="Search targets" />
            </label>
            <div className="chips" role="group" aria-label="Target type">
              {FILTERS.filter((filter) => filter !== "vms" || hasHypervisorTargets || typeFilter === "vms").map((f) => {
                const n = f === "all" ? targets.length : targets.filter((t) => f === "vms" ? isVm(t) : t.type === f).length;
                return (
                  <button key={f} className={`chip ${typeFilter === f ? "active" : ""}`} aria-pressed={typeFilter === f} onClick={() => setTypeFilter(f)}>
                    {f === "all" ? "All" : f === "vms" ? "VMs" : f}<span style={{ opacity: 0.6, marginLeft: 6, fontFamily: "var(--mono)" }}>{n}</span>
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

          <div className="grid dashboard-target-grid">
            {visibleGroups.map(({ group, vms }, i) => (
              <TargetCard key={group.key} group={group} vms={vms} index={i} selected={selected} onSelect={selectTarget}
                expandVms={typeFilter === "vms" || Boolean(query.trim())} />
            ))}
            {visibleTargets.length === 0 && (
              <div className="empty" style={{ gridColumn: "1 / -1" }}>
                <span className="e-ico"><Icon name="search" size={22} /></span>
                No targets match your filters.
                <button className="btn small ghost" onClick={() => { setQuery(""); setTypeFilter("all"); }}>Clear filters</button>
              </div>
            )}
          </div>
        </section>
      )}

      {!loaded && <div className="skeleton sk-card" role="status" aria-label="Loading targets" />}
      {loaded && connected && targets.length === 0 && (
        <section className="panel dashboard-onboarding" aria-labelledby="dashboard-onboarding">
          <span className="p-ico"><Icon name="grid" size={21} /></span>
          <div>
            <h2 id="dashboard-onboarding">Start monitoring</h2>
            <p>Add a device or service by address, or discover devices on your network.</p>
            <div className="dashboard-onboarding-actions">
              <button className="btn" onClick={() => setShowManager(true)}>Add a target</button>
              <button className="btn ghost" onClick={() => setShowDiscovery(true)}>Discover devices</button>
            </div>
          </div>
        </section>
      )}

      {loaded && (
        <div className={selectedTarget ? "layout" : undefined}>
          {selectedTarget && (
            <div className="panel reveal target-details" id="selected-target-details" ref={detailsRef} style={{ animationDelay: "80ms" }}>
              <div className="panel-head">
                <div className="left">
                  <span className="p-ico"><Icon name="activity" size={17} /></span>
                  <div>
                    <h2 tabIndex={-1} ref={historyHeading}>{selectedTarget.name}</h2>
                    <span className="hint">
                      {selectedTarget.paused ? "Local monitoring paused · " : ""}
                      last {windowLabel} · {selectedTarget.type === "ilo" ? "temperature / power" : isHostChart ? "CPU / memory %" : "latency (ms)"}
                    </span>
                  </div>
                </div>
                <div className="hist-tools">
                  <div className="win-seg" role="group" aria-label="Time window">
                    {WINDOWS.map((w) => (
                      <button key={w} className={w === windowMin ? "on" : ""} aria-pressed={w === windowMin} onClick={() => setWindowMin(w)}>
                        {w >= 60 ? `${w / 60}h` : `${w}m`}
                      </button>
                    ))}
                  </div>
                  {isVm(selectedTarget) ? (
                    <button className="btn ghost small" onClick={() => { setEditVm(selectedTarget.name); setShowManager(true); }}>
                      <Icon name="pencil" size={14} />Edit VM monitor
                    </button>
                  ) : <span className="type-tag"><Icon name="clock" size={12} />{selectedTarget.type}</span>}
                  <button type="button" className="btn ghost small" disabled={changingMonitoring !== null}
                    onClick={() => void toggleMonitoring(selectedTarget)}>
                    <Icon name={selectedTarget.paused ? "play" : "pause"} size={14} />
                    {changingMonitoring === selectedTarget.name ? "Saving…" : selectedTarget.paused ? "Resume monitoring" : "Pause monitoring"}
                  </button>
                </div>
              </div>
              {selectedType === "snmp" && (
                <>
                  <div className="bw-head"><Icon name="share-2" size={14} />Interface throughput</div>
                  <BandwidthChart bandwidth={bandwidth} />
                  <div className="bw-divider" />
                </>
              )}
              <HistoryChart samples={history} type={selectedTarget.type} />
              {(selectedTarget.type === "vmware" || selectedTarget.type === "ilo") && <HardwareTimeline targets={targets} />}
              <ProbeLocations key={selectedTarget.name} target={selectedTarget} />
              {selectedTarget.type === "vmware" && <HypervisorFacts target={selectedTarget} />}
              {selectedTarget.type === "ilo" && <IloFacts target={selectedTarget} />}
              {!isHostChart && latencyStats && (
                <div className="lat-stats">
                  <span><em>min</em>{latencyStats.min.toFixed(1)} ms</span>
                  <span><em>avg</em>{latencyStats.avg.toFixed(1)} ms</span>
                  <span><em>max</em>{latencyStats.max.toFixed(1)} ms</span>
                </div>
              )}
              {selectedTarget.type === "snmp" && !selectedTarget.paused && (
                <SnmpExplorer target={selectedTarget} notify={notify} onChanged={refresh} />
              )}
            </div>
          )}
          <AlertsPanel active={active} recent={recent} targets={targets} onChanged={refresh} />
        </div>
      )}

      {warRoom && <WarRoom targets={targets} active={active} connected={connected} onExit={() => setWarRoom(false)} />}
      {showTopology && <Topology open={showTopology} onClose={() => setShowTopology(false)} notify={notify} targets={targets} />}
      <Discovery open={showDiscovery} onClose={() => { setShowDiscovery(false); setFocusHypervisor(false); }}
        focusHypervisor={focusHypervisor} notify={notify} onChanged={refresh}
        onOpenTopology={() => setShowTopology(true)} />
      {showCalendar && <RenewalCalendar onClose={() => setShowCalendar(false)} />}
      <UptimeReport open={showReport} onClose={() => setShowReport(false)} />
      <Notifications open={showNotify} onClose={() => setShowNotify(false)} notify={notify} browser={browser} />
      <TargetManager open={showManager} onClose={() => { setShowManager(false); setEditVm(null); }}
        editTarget={editVm} targets={targets} onChanged={refresh} onRetarget={retarget} notify={notify} />
      <Toasts toasts={toasts} onDismiss={dismiss} />
    </main>
  );
}


function DashboardClock() {
  const [clock, setClock] = useState<string | null>(null);
  useEffect(() => {
    const tick = () => setClock(new Date().toLocaleTimeString([], {
      hour: "2-digit", minute: "2-digit", second: "2-digit",
    }));
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);
  return clock && <span className="clock">{clock}</span>;
}
