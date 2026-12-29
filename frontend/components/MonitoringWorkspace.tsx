"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import FleetOverview from "@/components/FleetOverview";
import { download } from "@/lib/topology";
import WorkspaceDock from "@/components/WorkspaceDock";
import TargetDetailsSummary from "@/components/TargetDetailsSummary";
import { administratorPages, toolPages, type ToolPage } from "@/lib/tool-pages";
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
import ThemeSettings from "@/components/ThemeSettings";
import WorkspaceBackup from "@/components/WorkspaceBackup";
import Topology from "@/components/Topology";
import InternetTrafficCards from "@/components/InternetTrafficCards";
import RenewalCalendar from "@/components/RenewalCalendar";
import UptimeReport from "@/components/UptimeReport";
import WarRoom from "@/components/WarRoom";
import Icon from "@/components/Icon";
import NetworkTools from "@/components/NetworkTools";
import UserProfile from "@/components/UserProfile";
import Users from "@/components/Users";
import { AccountProfile, roleNames, useSession } from "@/components/AuthGate";
import { Toasts, useToasts } from "@/components/Toast";
import { useBrowserNotifications } from "@/lib/useBrowserNotifications";
import { useUnreadAlerts } from "@/lib/useUnreadAlerts";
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
const DASHBOARD_VIEWS = { overview: "Overview", targets: "Targets", alerts: "Alerts" } as const;
type DashboardView = keyof typeof DASHBOARD_VIEWS;
const VIEW_ORDER = Object.keys(DASHBOARD_VIEWS) as DashboardView[];

function dashboardViewFromUrl(): DashboardView {
  const { search, hash } = window.location;
  const view = new URLSearchParams(search).get("view");
  if (view === "overview" || view === "targets" || view === "alerts") return view;
  if (hash === "#dashboard-targets") return "targets";
  if (hash === "#dashboard-alerts") return "alerts";
  return "overview";
}

export default function MonitoringWorkspace({tool}: {tool?: ToolPage}) {
  const { account } = useSession();
  const administrator = account.role === "admin";
  const restrictedPage = tool && administratorPages.has(tool) && !administrator;
  const router = useRouter();
  const home = useCallback(() => router.push("/"), [router]);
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
  const [dashboardView, setDashboardView] = useState<DashboardView>("overview");
  const [focusHypervisor, setFocusHypervisor] = useState(false);
  const [editTarget, setEditTarget] = useState<string | null>(null);
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    setFocusHypervisor(params.has("hypervisor"));
    setEditTarget(params.get("target"));
  }, [tool]);
  useEffect(() => {
    if (tool) return;
    const syncView = () => setDashboardView(dashboardViewFromUrl());
    syncView();
    window.addEventListener("popstate", syncView);
    window.addEventListener("hashchange", syncView);
    return () => {
      window.removeEventListener("popstate", syncView);
      window.removeEventListener("hashchange", syncView);
    };
  }, [tool]);
  const [changingMonitoring, setChangingMonitoring] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<TargetFilter>("all");
  const [statusFilter, setStatusFilter] = useState<"all" | "up" | "down">("all");
  const [sortBy, setSortBy] = useState<SortKey>("status");
  const { toasts, notify, dismiss } = useToasts();
  const browser = useBrowserNotifications(active);
  const { unreadCount, markRead } = useUnreadAlerts(active);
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
    if (!selected || tool || dashboardView !== "targets") return;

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
  }, [selected, windowMin, selectedType, tool, dashboardView]);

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
        if (statusFilter !== "all" && (t.paused || t.latest?.up !== Number(statusFilter === "up"))) return false;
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
  }, [targets, groups, query, statusFilter, typeFilter, sortBy]);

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
      detailsRef.current?.scrollIntoView({ block: "start" });
      historyHeading.current?.focus({ preventScroll: true });
      return;
    }
    focusDetails.current = true;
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

  function showDashboardView(view: DashboardView, focusTab = false) {
    if (view !== dashboardView) {
      const url = new URL(window.location.href);
      if (view === "overview") url.searchParams.delete("view");
      else url.searchParams.set("view", view);
      url.hash = "";
      window.history.pushState(null, "", url);
      setDashboardView(view);
    }
    if (focusTab) document.getElementById(`dashboard-tab-${view}`)?.focus();
  }

  function filterFleet(status: "all" | "up" | "down") {
    setStatusFilter(status);
    setTypeFilter("all");
    setQuery("");
    showDashboardView("targets", true);
  }

  function exportTargets() {
    // Prefix spreadsheet formula characters in operator-provided names and addresses.
    const quote = (value: string) => {
      const safe = /^(?:[\t\r\n]|\s*[=+@-])/.test(value) ? "'" + value : value;
      return `"${safe.replaceAll('"', '""')}"`;
    };
    const rows = targets.map(target => [target.name, target.address, target.type,
      target.paused ? "Paused" : !target.latest ? "Awaiting" : target.latest.up ? "Up" : "Down",
      target.latest ? new Date(target.latest.ts * 1000).toISOString() : ""]);
    download("aurora-targets.csv", [["Target", "Address", "Monitor", "Status", "Last check"], ...rows]
      .map(row => row.map(quote).join(",")).join("\r\n"), "text/csv;charset=utf-8");
  }

  return (
    <main className="shell dashboard-shell corbel-workspace">
      <a href="#workspace-main" className="workspace-skip">Skip to content</a>
      <header className="corbel-title-row" id="workspace-content" tabIndex={-1}>
        <h1>{tool ? toolPages[tool].label : "Dashboard"}</h1>
        <WorkspaceDock tool={tool} administrator={administrator}
          onDashboardClick={!tool && dashboardView !== "overview" ? () => showDashboardView("overview") : undefined} />
        <span role="status" className={`live-pill ${connected ? "on" : loaded ? "off" : ""}`}>
          <span className={`dot ${connected ? "" : "err"}`} aria-hidden="true" />
          {connected ? "Live monitoring" : loaded ? "Offline" : "Connecting"}
        </span>
      </header>
      <div className="workspace-view" id="workspace-main" tabIndex={-1} key={tool ?? "dashboard"}>

      {error && tool !== "network-tools" && tool !== "profile" && (
        <div className="error-banner" role="alert">
          <Icon name="alert-triangle" size={18} />
          Could not refresh monitoring data. {error}
        </div>
      )}

      {restrictedPage && <p className="panel" role="status">An administrator account is required for this page.</p>}
      {!restrictedPage && !administrator && <p className="hint account-role">
        Signed in as {account.username} · {roleNames[account.role]}
      </p>}
      {!tool && <>
      <div className="corbel-overview-toolbar">
        <div className="fleet-segments" role="tablist" aria-label="Dashboard sections">
          {VIEW_ORDER.map((view, index) => (
            <button type="button" key={view} role="tab" id={`dashboard-tab-${view}`}
              aria-controls={`dashboard-view-${view}`} aria-selected={dashboardView === view}
              aria-describedby={view === "alerts" && unreadCount > 0 ? "dashboard-alert-count" : undefined}
              tabIndex={dashboardView === view ? 0 : -1}
              onClick={() => showDashboardView(view)}
              onKeyDown={(event) => {
                let next: DashboardView;
                switch (event.key) {
                  case "ArrowLeft": next = VIEW_ORDER[(index + VIEW_ORDER.length - 1) % VIEW_ORDER.length]; break;
                  case "ArrowRight": next = VIEW_ORDER[(index + 1) % VIEW_ORDER.length]; break;
                  case "Home": next = VIEW_ORDER[0]; break;
                  case "End": next = VIEW_ORDER[VIEW_ORDER.length - 1]; break;
                  default: return;
                }
                event.preventDefault();
                showDashboardView(next, true);
              }}>
              {DASHBOARD_VIEWS[view]}
              {view === "alerts" && unreadCount > 0 && (
                <span className="dashboard-alert-badge" aria-hidden="true">{unreadCount.toLocaleString()}</span>
              )}
            </button>
          ))}
        </div>
        {unreadCount > 0 && (
          <span className="workspace-sr" id="dashboard-alert-count">
            {unreadCount.toLocaleString()} unread {unreadCount === 1 ? "alert" : "alerts"}
          </span>
        )}
        <div className="corbel-clock"><Icon name="clock" size={15} /><DashboardClock /></div>
        <div className="corbel-overview-actions">
          {administrator && <Link href="/tools/manage" className="btn ghost"><Icon name="plus" size={16} />Manage targets</Link>}
          <button type="button" className="btn" disabled={!targets.length} onClick={exportTargets}><Icon name="download" size={16} />Export</button>
        </div>
      </div>
      <div role="tabpanel" id="dashboard-view-overview" aria-labelledby="dashboard-tab-overview"
        hidden={dashboardView !== "overview"} tabIndex={0}>
        {dashboardView === "overview" && <>
          <FleetOverview ready={connected || targets.length > 0} connected={connected} onFilter={filterFleet}
            onAlerts={() => showDashboardView("alerts", true)}
            counts={{total: targets.length, up: upCount, down: downCount, paused: pausedCount,
              awaiting, alerts: active.length, types: typeCount}} />
          <InternetTrafficCards />
        </>}
      </div>
      <div role="tabpanel" id="dashboard-view-targets" aria-labelledby="dashboard-tab-targets"
        hidden={dashboardView !== "targets"} tabIndex={0}>
      {dashboardView === "targets" && <>
      {targets.length > 0 && (
        <section className="corbel-target-section" aria-labelledby="dashboard-targets">
          <div className="dashboard-section-heading">
            <h2 id="dashboard-targets" tabIndex={-1}>Monitored targets</h2>
            <span>{visibleTargets.length} of {targets.length}</span>
            {hasHypervisorTargets && administrator && (
              <Link className="btn ghost small" href="/tools/discover?hypervisor=1">
                <Icon name="server" size={15} />Manage VMs
              </Link>
            )}
          </div>
          <div className="toolbar">
            <label className="select-wrap">
              <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value as typeof statusFilter)} aria-label="Filter by status">
                <option value="all">All statuses</option><option value="up">Up</option><option value="down">Down</option>
              </select><span className="chev"><Icon name="chevron-down" size={16} /></span>
            </label>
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
                <button className="btn small ghost" onClick={() => { setQuery(""); setTypeFilter("all"); setStatusFilter("all"); }}>Clear filters</button>
              </div>
            )}
          </div>
        </section>
      )}

      {!loaded && <div className="skeleton sk-card" role="status" aria-label="Loading targets" />}
      {loaded && connected && targets.length === 0 && (
        <section className="panel dashboard-onboarding" aria-labelledby="dashboard-targets">
          <span className="p-ico"><Icon name="grid" size={21} /></span>
          <div>
            <h2 id="dashboard-targets" tabIndex={-1}>Start monitoring</h2>
            <p>{administrator ? "Add a device or service by address, or discover devices on your network." : "An administrator can add targets to this workspace."}</p>
            <div className="dashboard-onboarding-actions">
              {administrator && <Link className="btn" href="/tools/manage">Add a target</Link>}
              <Link className="btn ghost" href="/tools/discover">Discover devices</Link>
            </div>
          </div>
        </section>
      )}

      {loaded && (
        <div className="dashboard-inspection">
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
                  {administrator && <><Link className="btn ghost small" href={`/tools/manage?target=${encodeURIComponent(selectedTarget.name)}`}>
                    <Icon name="pencil" size={14} />Edit monitor
                  </Link>
                  <button type="button" className="btn ghost small" disabled={changingMonitoring !== null}
                    onClick={() => void toggleMonitoring(selectedTarget)}>
                    <Icon name={selectedTarget.paused ? "play" : "pause"} size={14} />
                    {changingMonitoring === selectedTarget.name ? "Saving…" : selectedTarget.paused ? "Resume monitoring" : "Pause monitoring"}
                  </button></>}
                </div>
              </div>
              <TargetDetailsSummary key={`summary:${selectedTarget.name}`} target={selectedTarget} alerts={active} />
              {selectedType === "snmp" && (
                <>
                  <div className="bw-head"><Icon name="share-2" size={14} />Interface throughput</div>
                  <BandwidthChart bandwidth={bandwidth} />
                  <div className="bw-divider" />
                </>
              )}
              <HistoryChart samples={history} type={selectedTarget.type} />
              {(selectedTarget.type === "vmware" || selectedTarget.type === "ilo") && <HardwareTimeline targets={targets} />}
              <ProbeLocations key={`locations:${selectedTarget.name}`} target={selectedTarget} />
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
        </div>
      )}
      </>}
      </div>
      <div role="tabpanel" id="dashboard-view-alerts" aria-labelledby="dashboard-tab-alerts"
        hidden={dashboardView !== "alerts"} tabIndex={0}>
        {dashboardView === "alerts" && (loaded
          ? <AlertsPanel active={active} recent={recent} targets={targets} onRead={markRead} />
          : <div className="skeleton sk-card" role="status" aria-label="Loading alerts" />)}
      </div>

      </>}
      {tool === "war-room" && <WarRoom targets={targets} active={active} connected={connected} onExit={home} />}
      {tool === "topology" && <Topology open onClose={home} notify={notify} targets={targets} />}
      {tool === "discover" && <Discovery open focusHypervisor={focusHypervisor} notify={notify} onChanged={refresh}
        onOpenTopology={() => router.push("/tools/topology")} />}
      {tool === "calendar" && <RenewalCalendar />}
      {tool === "reports" && <UptimeReport open />}
      {tool === "network-tools" && <NetworkTools />}
      {tool === "profile" && <><AccountProfile /><UserProfile /></>}
      {tool === "users" && administrator && <Users />}
      {tool === "notifications" && administrator && <Notifications open notify={notify} browser={browser} />}
      {tool === "settings" && administrator && <><ThemeSettings /><WorkspaceBackup /></>}
      {administrator && (tool === "manage" || tool === "settings") && <TargetManager key={tool} open
        section={tool === "settings" ? "settings" : "targets"} editTarget={editTarget}
        targets={targets} onChanged={refresh} onRetarget={retarget} notify={notify} />}
      </div>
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
