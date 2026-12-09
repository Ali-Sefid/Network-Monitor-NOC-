"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Icon from "@/components/Icon";
import type { Notify } from "@/components/Toast";
import {
  cancelHypervisorRefresh, clearTargetHistory, connectHypervisor, disconnectHypervisor,
  fetchHypervisor, monitorHypervisorHosts, monitorHypervisorVms, refreshHypervisor,
  restoreHypervisor, restoreTarget, restoreTargetHistory, unmonitorHypervisor,
  type HypervisorConnectResult, type HypervisorHost, type HypervisorInventory,
  type HypervisorConnection, type HypervisorState, type HypervisorVm,
} from "@/lib/api";

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

/** vSphere already folds the version into the product name, so do not print it twice. */
function aboutLine(inv: HypervisorInventory | null, conn: HypervisorConnection | null): string {
  const name = inv?.about?.full_name || conn?.product || "";
  const version = inv?.about?.version || conn?.version || "";
  if (!name) return version || "—";
  return version && !name.includes(version) ? `${name} ${version}` : name;
}

function fmtPct(pct: number | null): string {
  if (pct == null) return "—";
  return `${pct < 10 ? pct.toFixed(1) : pct.toFixed(0)}%`;
}

/** vSphere reports memory in MB; a NOC reads it in GB above a terabyte. */
function fmtMem(mb: number | null): string {
  if (mb == null) return "—";
  if (mb >= 1048576) return `${(mb / 1048576).toFixed(1)} TB`;
  if (mb >= 1024) return `${(mb / 1024).toFixed(mb >= 16384 ? 0 : 1)} GB`;
  return `${Math.round(mb)} MB`;
}

function fmtUptime(sec: number | null): string {
  if (sec == null) return "—";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${Math.floor((sec % 3600) / 60)}m`;
  return `${Math.floor(sec / 60)}m`;
}

function fmtClock(ts: number | null | undefined): string {
  if (!ts) return "never";
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/** A meter never runs off its track; vSphere can briefly report over-commit above 100. */
function clampPct(pct: number | null): number {
  return pct == null ? 0 : Math.max(0, Math.min(100, pct));
}

function hostStateTone(state: string): "ok" | "bad" | "warn" {
  if (state === "connected") return "ok";
  return state === "maintenance" || state === "" ? "warn" : "bad";
}

function powerTone(state: string): "on" | "off" | "susp" {
  if (state === "poweredOn") return "on";
  if (state === "poweredOff") return "off";
  return "susp";
}

function powerLabel(state: string): string {
  if (state === "poweredOn") return "on";
  if (state === "poweredOff") return "off";
  return state.replace(/^powered/, "") || state || "unknown";
}

/** A meter is the whole point of the panel: percentage first, absolute figures second. */
function Meter({ pct, sub, tone }: { pct: number | null; sub: string; tone: "cpu" | "mem" }) {
  const width = clampPct(pct);
  return (
    <span className="hv-meter">
      <span className="hv-meter-top">
        <b className={pct == null ? "none" : ""}>{fmtPct(pct)}</b>
        <em>{sub}</em>
      </span>
      <span className={`hv-track ${tone}`}><i style={{ width: `${width}%` }} /></span>
    </span>
  );
}

export default function Hypervisor({ notify, onChanged }: { notify: Notify; onChanged: () => void }) {
  const [st, setSt] = useState<HypervisorState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [showOpts, setShowOpts] = useState(false);
  const [editing, setEditing] = useState(false);
  const [endpoint, setEndpoint] = useState("");
  const [port, setPort] = useState("");
  const [user, setUser] = useState("");
  const [password, setPassword] = useState("");
  const [monitorHosts, setMonitorHosts] = useState(false);
  const [mock, setMock] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [approval, setApproval] = useState<HypervisorConnectResult | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [query, setQuery] = useState("");
  const [hostFilter, setHostFilter] = useState("all");
  const [confirmForget, setConfirmForget] = useState(false);
  const [showCert, setShowCert] = useState(false);
  const seenRefresh = useRef<string | null>(null);
  const loadSeq = useRef(0);

  const load = useCallback(async () => {
    const mine = ++loadSeq.current;
    try {
      const next = await fetchHypervisor();
      if (mine === loadSeq.current) setSt(next);
    } catch (e) {
      if (mine === loadSeq.current) setError(e instanceof Error ? e.message : "Cannot reach the hypervisor API");
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  // Fast while a read is in flight, quiet afterwards: an inventory is not a live metric.
  const refreshing = st?.refresh?.status === "running";
  useEffect(() => {
    const id = setInterval(load, refreshing ? 1200 : 10000);
    return () => clearInterval(id);
  }, [load, refreshing]);

  // Announce a read only when it changes under us, never the stale one left in memory.
  useEffect(() => {
    const r = st?.refresh;
    if (!r) return;
    const key = `${r.id}:${r.status}`;
    if (seenRefresh.current === key) return;
    const first = seenRefresh.current === null;
    seenRefresh.current = key;
    if (first || r.status === "running") return;
    if (r.status === "done") notify(`Hypervisor read · ${plural(r.hosts, "host")}, ${plural(r.vms, "virtual machine")}`, "success");
    else if (r.status === "error") notify(r.error ?? "The hypervisor read failed", "error");
  }, [st?.refresh, notify]);

  const conn = st?.connection ?? null;
  const inventory = st?.inventory ?? null;
  const monitored = st?.monitored ?? {};
  const connected = !!st?.connected;
  const stats = inventory?.stats;

  // A fingerprint and authorization belong to one host:port. Editing either invalidates both.
  useEffect(() => { setApproval(null); setAuthorized(false); }, [endpoint, port]);

  const prefill = useCallback(() => {
    setEndpoint(conn?.host ?? "");
    setPort(conn?.port && conn.port !== 443 ? String(conn.port) : "");
    setUser(conn?.user ?? "");
    setPassword("");
    setMonitorHosts(!!conn?.monitor_hosts);
    setMock(conn?.mode === "mock");
    setEditing(true);
    setError(null);
  }, [conn]);

  const doConnect = async (approve?: string | null) => {
    setBusy(true);
    setError(null);
    try {
      const res = await connectHypervisor({
        host: endpoint, port: port ? Number(port) : null, user, password,
        approve: approve ?? null, mock, monitor_hosts: monitorHosts,
      });
      if (res.status === "needs_approval") { setApproval(res); setShowOpts(false); return; }
      if (res.status === "failed") {
        setError([res.error, res.hint].filter(Boolean).join(" — "));
        return;
      }
      setApproval(null);
      setEditing(false);
      setPassword("");
      const s = res.inventory?.stats;
      notify(`Connected to ${res.detected ?? "the hypervisor"}${s ? ` · ${plural(s.vms, "virtual machine")}` : ""}`, "success");
      if (monitorHosts) onChanged();
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "The hypervisor connect failed");
    } finally {
      setBusy(false);
    }
  };

  const doRefresh = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await refreshHypervisor();
      setSt((cur) => (cur ? { ...cur, refresh: r } : cur));
    } catch (e) {
      // 409 = a read is already running, 422 = the endpoint or the result is out of scope.
      setError(e instanceof Error ? e.message : "The hypervisor read could not start");
    } finally {
      setBusy(false);
    }
  };

  const doCancel = async () => {
    try {
      const r = await cancelHypervisorRefresh();
      if (r) setSt((cur) => (cur ? { ...cur, refresh: r } : cur));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Cancelling the read failed");
    }
  };

  const doMonitor = async (moids: string[]) => {
    if (moids.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const r = await monitorHypervisorVms(moids);
      if (r.created.length) notify(`Monitoring ${plural(r.created.length, "virtual machine")} — alerts, uptime and history now cover them`, "success");
      else if (r.updated.length) notify(`Already monitored · ${r.updated.join(", ")}`, "info");
      if (r.refused.length) notify(r.refused.join(" "), "error");
      setSelected(new Set());
      onChanged();
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start monitoring those virtual machines");
    } finally {
      setBusy(false);
    }
  };

  const doMonitorHost = async (moid: string, label: string) => {
    setBusy(true);
    setError(null);
    try {
      const r = await monitorHypervisorHosts([moid]);
      if (r.created.length) notify(`Monitoring ${label} — a host going dark now alerts like any device`, "success");
      else if (r.existing.length) notify(`Already monitored · ${r.existing.join(", ")}`, "info");
      if (r.refused.length) notify(r.refused.join(" "), "error");
      onChanged();
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start monitoring that host");
    } finally {
      setBusy(false);
    }
  };

  /** Stopping is the Manage panel's delete, so the target's record goes with it. */
  const doStop = async (moid: string, name: string) => {
    setBusy(true);
    setError(null);
    try {
      const r = await unmonitorHypervisor([moid]);
      if (r.removed.length) {
        notify(`Stopped monitoring ${name} — its history went with the target`, "info", {
          label: "Undo",
          onClick: async () => {
            try {
              const back = await restoreTarget(name);
              notify(back.history ? `${name} is monitored again, history included`
                : `${name} is monitored again — its history had already been dropped`,
                back.history ? "success" : "info");
              onChanged();
              await load();
            } catch (e) {
              notify(e instanceof Error ? e.message : "Undo failed", "error");
            }
          },
        });
      }
      if (r.refused.length) notify(r.refused.join(" "), "error");
      onChanged();
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not stop monitoring that device");
    } finally {
      setBusy(false);
    }
  };

  const doClearHistory = async (name: string) => {
    setBusy(true);
    setError(null);
    try {
      const r = await clearTargetHistory(name);
      notify(`Cleared ${plural(r.samples, "sample")}, ${plural(r.alerts, "alert")} and the uptime record of ${name}`,
        "info", {
          label: "Undo",
          onClick: async () => {
            try {
              const back = await restoreTargetHistory(name);
              notify(back.restored ? `Restored ${plural(back.restored, "record")} of ${name}`
                : `Nothing left to restore for ${name}`, back.restored ? "success" : "info");
              onChanged();
            } catch (e) {
              notify(e instanceof Error ? e.message : "Undo failed", "error");
            }
          },
        });
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not clear that device's history");
    } finally {
      setBusy(false);
    }
  };

  const doForget = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await disconnectHypervisor(true);
      setConfirmForget(false);
      setSelected(new Set());
      setEditing(false);
      const dropped = plural(r.targets.length, "target");
      notify(`Forgot ${r.connection?.host ?? "the endpoint"}${r.targets.length ? ` and removed ${dropped}` : ""}`, "info", {
        label: "Undo",
        onClick: async () => {
          try {
            const back = await restoreHypervisor();
            onChanged();
            await load();
            notify(back.restored ? "Endpoint restored, password included" : "That endpoint is already back",
              back.restored ? "success" : "info");
          } catch (e) {
            notify(e instanceof Error ? e.message : "Undo failed", "error");
          }
        },
      });
      onChanged();
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not forget that endpoint");
    } finally {
      setBusy(false);
    }
  };

  const toggle = (moid: string) => {
    setSelected((cur) => {
      const next = new Set(cur);
      if (next.has(moid)) next.delete(moid); else next.add(moid);
      return next;
    });
  };

  const vms = inventory?.vms ?? [];
  const hosts = inventory?.hosts ?? [];
  const hostNames = useMemo(() => hosts.map((h) => h.name), [hosts]);
  // A filter naming a host the current inventory no longer has empties the table while
  // the select still reads "All hosts" — and re-picking that option fires no change, so
  // the operator has no way back. Fall through to the whole inventory instead.
  const shownHostFilter = hostFilter === "all" || hostNames.includes(hostFilter) ? hostFilter : "all";
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return vms.filter((v) => {
      if (shownHostFilter !== "all" && v.host !== shownHostFilter) return false;
      if (!q) return true;
      return `${v.name} ${v.host} ${v.guest_os} ${v.guest_hostname} ${v.ips.join(" ")} ${v.datastore}`
        .toLowerCase().includes(q);
    });
  }, [vms, query, shownHostFilter]);
  const selectable = useMemo(() => filtered.filter((v) => !v.template && !monitored[v.moid]), [filtered, monitored]);
  // A refresh or a reconnect retires machines: a tick on a VM that is gone would inflate
  // the counter and then be refused by the backend when it is submitted.
  const kept = useMemo(() => {
    const live = new Set(vms.filter((v) => !v.template && !monitored[v.moid]).map((v) => v.moid));
    return new Set([...selected].filter((moid) => live.has(moid)));
  }, [selected, vms, monitored]);
  const allSelected = selectable.length > 0 && selectable.every((v) => kept.has(v.moid));
  const chosen = useMemo(() => [...kept], [kept]);

  const formOpen = !connected || editing;
  const canConnect = !!endpoint.trim() && !!user.trim() && authorized && !busy
    && (mock || !!password || !!conn?.password_set);

  return (
    <div className="dis-deep dis-hv">
      <div className="dis-deep-head">
        <span className="dis-deep-ico hv-ico"><Icon name="server" size={18} /></span>
        <div className="dis-deep-title">
          <h3>Hypervisor <span className="dis-deep-badge hv-badge">vSphere</span></h3>
          <p>Read an ESXi host or vCenter and its virtual machines through the management API</p>
        </div>
        {connected && (
          <div className="hv-head-actions">
            <span className={`hv-detected ${st?.detected === "vCenter" ? "vc" : "esxi"}`}>
              <Icon name={st?.detected === "vCenter" ? "layers" : "server"} size={13} />{st?.detected}
            </span>
            <button className={`chip ${showOpts ? "active" : ""}`} onClick={() => setShowOpts((v) => !v)} aria-expanded={showOpts}>
              <Icon name="sliders" size={13} />{showOpts ? "Hide details" : "Details"}
            </button>
          </div>
        )}
      </div>

      <div className="dis-deep-warn">
        <Icon name="shield-check" size={15} />
        <span>Read-only inventory: this panel asks vSphere for state and never changes it.
          The password is stored locally, never sent back to the browser, and is only used for a
          certificate whose fingerprint you approved. Connect to a hypervisor you manage.</span>
      </div>

      {error && (
        <div className="hv-err">
          <Icon name="alert-triangle" size={16} />
          <span>{error}</span>
          <button className="icon-btn hv-err-x" onClick={() => setError(null)} aria-label="Dismiss"><Icon name="x" size={15} /></button>
        </div>
      )}

      {approval && (
        <div className="hv-approve">
          <div className="hv-approve-head">
            <Icon name="key" size={16} />
            <span>Trust {approval.host}:{approval.port}?</span>
          </div>
          <p className="hv-approve-text">
            First contact with this endpoint. vSphere certificates are self-signed, so nothing has been
            sent to it yet — approve this fingerprint and the app will pin it. Later connects must present
            exactly this value, which is what stops your vSphere password from going to an
            impersonating host.
          </p>
          <div className="hv-pin">{approval.fingerprint}</div>
          <div className="hv-approve-meta">
            <span><Icon name="hash" size={12} />{approval.algorithm}</span>
            <span><Icon name="shield" size={12} />TLS {approval.tls_version}</span>
            <button className="hv-link" onClick={() => setShowCert((v) => !v)}>
              <Icon name={showCert ? "eye-off" : "eye"} size={12} />{showCert ? "Hide" : "Show"} certificate
            </button>
          </div>
          {showCert && approval.certificate_pem && <pre className="hv-cert">{approval.certificate_pem}</pre>}
          <div className="hv-approve-foot">
            <button className="btn success" onClick={() => doConnect(approval.sha256 ?? null)} disabled={busy}>
              <Icon name="shield-check" size={16} />Approve and connect
            </button>
            <button className="btn ghost" onClick={() => setApproval(null)} disabled={busy}>
              <Icon name="x" size={15} />Not this host
            </button>
          </div>
          <p className="hint-text">
            <Icon name="info" size={13} />Compare it with the thumbprint the ESXi/vCenter console or your
            existing vSphere client shows for this host before approving.
          </p>
        </div>
      )}

      {formOpen && !approval && (
        <div className="hv-form">
          <div className="hv-form-row">
            <div className="field hv-field-end">
              <label htmlFor="hv-host">Management IP or hostname</label>
              <div className="hv-host-input">
                <Icon name="server" size={17} />
                <input id="hv-host" className="input" value={endpoint} onChange={(e) => setEndpoint(e.target.value)}
                  placeholder="10.0.0.5 · vcenter.corp.local · https://10.0.0.5/ui" spellCheck={false}
                  autoComplete="off" disabled={busy}
                  onKeyDown={(e) => { if (e.key === "Enter" && canConnect) doConnect(null); }} />
                <input className="input hv-port" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))}
                  placeholder="443" inputMode="numeric" aria-label="Port, blank means 443" disabled={busy} />
              </div>
              <p className="hint-text">
                <Icon name="info" size={13} />One field for both: a vCenter address fans out to every host it
                manages, an ESXi address returns that host.
              </p>
            </div>
            <div className="hv-creds">
              <div className="field">
                <label htmlFor="hv-user">vSphere username</label>
                <input id="hv-user" className="input" value={user} onChange={(e) => setUser(e.target.value)}
                  placeholder="readonly@vsphere.local" spellCheck={false} autoComplete="off" disabled={busy} />
              </div>
              <div className="field">
                <label htmlFor="hv-pass">Password</label>
                <input id="hv-pass" className="input" type="password" value={password}
                  onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" disabled={busy}
                  placeholder={conn?.password_set ? "blank keeps the stored one" : "vSphere password"} />
              </div>
            </div>
          </div>

          {showOpts && (
            <div className="hv-opts">
              <label className="dis-deep-check">
                <input type="checkbox" checked={monitorHosts} onChange={(e) => setMonitorHosts(e.target.checked)} disabled={busy} />
                Monitor the ESXi hosts as targets
              </label>
              <label className="dis-deep-check">
                <input type="checkbox" checked={mock} onChange={(e) => setMock(e.target.checked)} disabled={busy} />
                Mock inventory <span className="dis-flag">no hardware needed</span>
              </label>
            </div>
          )}
          {!showOpts && (
            <p className="hint-text hv-more">
              <Icon name="info" size={13} />A read-only vSphere role is enough — nothing here needs write access.
              <button className="hv-link" onClick={() => setShowOpts(true)}><Icon name="sliders" size={12} />Options</button>
            </p>
          )}

          <div className="dis-deep-foot">
            <label className="dis-deep-auth">
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} disabled={busy} />
              I manage this endpoint / am authorized to connect to it
            </label>
            <div className="hv-foot-actions">
              {editing && connected && (
                <button className="btn ghost" onClick={() => { setEditing(false); setError(null); }} disabled={busy}>
                  <Icon name="x" size={15} />Keep current
                </button>
              )}
              <button className="btn success" onClick={() => doConnect(null)} disabled={!canConnect}>
                <Icon name="power" size={16} />{connected ? "Re-check endpoint" : "Connect"}
              </button>
            </div>
          </div>
        </div>
      )}

      {connected && conn && (
        <div className="hv-status">
          <span className="hv-endpoint"><Icon name="server" size={13} />{conn.host}{conn.port !== 443 ? `:${conn.port}` : ""}</span>
          <span className="hv-user"><Icon name="key" size={13} />{conn.user}</span>
          {conn.product && <span className="hv-product">{aboutLine(inventory, conn)}</span>}
          {conn.mode === "mock" && <span className="dis-mode mock">mock</span>}
          {stats && (
            <>
              <span className="hv-meta"><Icon name="cpu" size={13} />{plural(stats.hosts, "host")}</span>
              <span className="hv-meta"><Icon name="box" size={13} />{stats.powered_on}/{stats.vms} on</span>
              <span className="hv-meta"><Icon name="clock" size={13} />read {fmtClock(inventory?.collected_at)}</span>
            </>
          )}
          <div className="dis-progress-spacer" />
          {refreshing ? (
            <button className="btn danger small" onClick={doCancel}><Icon name="pause" size={15} />Cancel read</button>
          ) : (
            <button className="btn ghost small" onClick={doRefresh} disabled={busy}>
              <Icon name="refresh" size={15} />Read again
            </button>
          )}
          <button className="btn ghost small" onClick={prefill} disabled={busy}><Icon name="pencil" size={15} />Change</button>
          {confirmForget ? (
            <>
              <button className="btn danger small" onClick={doForget} disabled={busy}>
                <Icon name="trash" size={15} />Confirm forget
              </button>
              <button className="btn ghost small" onClick={() => setConfirmForget(false)} disabled={busy}>
                <Icon name="x" size={15} />Cancel
              </button>
            </>
          ) : (
            <button className="btn ghost small" onClick={() => setConfirmForget(true)} disabled={busy}>
              <Icon name="x" size={15} />Forget
            </button>
          )}
        </div>
      )}

      {confirmForget && connected && (
        <div className="hv-confirm">
          <Icon name="alert-triangle" size={15} />
          <span>Forgetting removes every hypervisor target this endpoint created
            {chosen.length > 0 ? " and clears your selection" : ""}. Undo brings the endpoint and its targets
            back exactly as they were.</span>
        </div>
      )}

      {refreshing && st?.refresh && (
        <div className="dis-progress st-running hv-progress">
          <div className="dis-progress-top">
            <span className="dis-status running"><span className="dis-radar" aria-hidden="true" /><span className="dot" />Reading</span>
            <span className="dis-cidr-tag"><Icon name="server" size={13} />{st.refresh.host}</span>
            <span className="hv-phase">{st.refresh.phase}</span>
            <div className="dis-progress-spacer" />
            <span className="dis-meta">{st.refresh.mode === "mock" ? "simulated" : "live vSphere"}</span>
          </div>
          <div className="dis-bar"><span style={{ width: st.refresh.phase === "reading inventory" ? "78%" : "26%" }} /></div>
        </div>
      )}

      {!refreshing && st?.refresh && st.refresh.status !== "done" && (
        <div className={`dis-progress st-${st.refresh.status} hv-progress`}>
          <div className="dis-progress-top">
            <span className={`dis-status ${st.refresh.status}`}><span className="dot" />
              {st.refresh.status === "cancelled" ? "Cancelled" : "Read failed"}
            </span>
            <div className="dis-progress-spacer" />
            <span className="dis-meta"><Icon name="clock" size={13} />{fmtClock(st.refresh.started_at)}</span>
          </div>
          {st.refresh.error && (
            <div className="dis-err">
              <Icon name="alert-triangle" size={14} />
              <span>{st.refresh.error}{st.refresh.hint ? ` — ${st.refresh.hint}` : ""}</span>
            </div>
          )}
        </div>
      )}

      {showOpts && connected && inventory && (
        <div className="hv-detail">
          <div className="hv-detail-grid">
            <span><em>Total CPU</em><b>{stats ? `${stats.cpu_cores} cores / ${stats.cpu_threads} threads` : "—"}</b></span>
            <span><em>Memory</em><b>{stats ? `${fmtMem(stats.mem_usage_mb)} of ${fmtMem(stats.mem_total_mb)} in use` : "—"}</b></span>
            <span><em>Storage</em><b>{stats ? `${stats.storage_used_gb.toFixed(1)} GB committed` : "—"}</b></span>
            <span><em>Templates</em><b>{stats ? plural(stats.templates, "template") : "—"}</b></span>
            <span><em>Endpoint</em><b>{aboutLine(inventory, conn)}</b></span>
            <span>
              <em>Pinned certificate</em>
              <b className="mono">{conn?.mode === "mock"
                ? "none — a mock read opens no TLS session"
                : conn?.pin ? `${conn.pin.slice(0, 8)}…${conn.pin.slice(-8)}` : "—"}</b>
            </span>
          </div>
        </div>
      )}

      {inventory && inventory.hosts.length > 0 && (
        <div className={`hv-hosts ${inventory.hosts.length > 1 ? "many" : ""}`}>
          {inventory.hosts.map((h) => (
            <HostCard key={h.moid} host={h} target={monitored[h.moid]} busy={busy}
              onMonitor={() => doMonitorHost(h.moid, h.name)}
              onStop={(name) => doStop(h.moid, name)} onClearHistory={doClearHistory} />
          ))}
        </div>
      )}

      {inventory && inventory.datastores.length > 0 && (
        <div className="hv-ds">
          <div className="hv-sub-head"><Icon name="layers" size={14} />Datastores</div>
          {inventory.datastores.map((d) => (
            <div key={d.moid} className="hv-ds-row">
              <span className="hv-ds-name" title={d.name}>{d.name}</span>
              <span className="hv-ds-type">{d.type || "—"}</span>
              <span className="hv-ds-bar">
                <i style={{ width: `${clampPct(d.used_pct)}%` }}
                  className={d.used_pct != null && d.used_pct >= 80 ? "hot" : ""} />
              </span>
              <span className="hv-ds-nums">
                {d.used_gb != null && d.capacity_gb != null ? `${d.used_gb.toFixed(0)} / ${d.capacity_gb.toFixed(0)} GB` : "—"}
                <b>{fmtPct(d.used_pct)}</b>
              </span>
              <small style={{gridColumn: "1 / -1"}}>{!d.accessible ? "Forecast unavailable" : d.forecast
                ? `${d.forecast.growth_gb_day} GB/day over ${d.forecast.window_days} days · ${d.forecast.days_left == null ? "No net growth" : "Estimated full in " + d.forecast.days_left + " days"}`
                : "Forecast needs three hourly readings spanning at least 24 hours."}</small>
              <span className={`hv-ds-flag ${d.accessible ? "ok" : "bad"}`}>{d.accessible ? "available" : "inaccessible"}</span>
            </div>
          ))}
        </div>
      )}

      {inventory && vms.length > 0 && (
        <>
          <div className="dis-results-head hv-vm-head">
            <h3><Icon name="box" size={16} />Virtual machines<span className="dis-count">{filtered.length}</span></h3>
            <div className="hv-vm-tools">
              <label className="search hv-search">
                <Icon name="search" size={16} />
                <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search VMs, hosts, IPs…" aria-label="Search virtual machines" />
              </label>
              {hosts.length > 1 && (
                <div className="select-wrap hv-host-filter">
                  <select value={shownHostFilter} onChange={(e) => setHostFilter(e.target.value)} aria-label="Filter by host">
                    <option value="all">All hosts</option>
                    {hostNames.map((n) => <option key={n} value={n}>{n}</option>)}
                  </select>
                  <span className="chev"><Icon name="chevron-down" size={15} /></span>
                </div>
              )}
            </div>
          </div>

          <div className="hv-monitor-bar">
            <label className="dis-deep-check">
              <input type="checkbox" checked={allSelected} onChange={() => {
                setSelected((cur) => {
                  if (selectable.every((v) => cur.has(v.moid))) {
                    const next = new Set(cur);
                    selectable.forEach((v) => next.delete(v.moid));
                    return next;
                  }
                  const next = new Set(cur);
                  selectable.forEach((v) => next.add(v.moid));
                  return next;
                });
              }} disabled={busy || selectable.length === 0} aria-label="Select every virtual machine in view" />
              Select all in view
            </label>
            <span className="hv-hint">
              <Icon name="info" size={13} />Discovered VMs appear on the dashboard automatically. Select an excluded VM to resume monitoring.
            </span>
            <div className="dis-progress-spacer" />
            {chosen.length > 0 && (
              <button className="btn ghost small" onClick={() => setSelected(new Set())} disabled={busy}>
                <Icon name="x" size={14} />Clear {chosen.length}
              </button>
            )}
            <button className="btn success small" onClick={() => doMonitor(chosen)}
              disabled={busy || chosen.length === 0}
              title={chosen.length ? `Monitor ${chosen.length} selected virtual machine${chosen.length === 1 ? "" : "s"}` : "Tick virtual machines first"}>
              <Icon name="plus" size={14} />Monitor selected ({chosen.length})
            </button>
          </div>

          <div className="hv-table" role="table" aria-label="Virtual machines">
            <div className="hv-body">
              <div className="hv-row hv-head" role="row">
                <span className="hv-cell dis-check" role="columnheader" />
                <span className="hv-cell" role="columnheader">Name</span>
                <span className="hv-cell" role="columnheader">Host</span>
                <span className="hv-cell" role="columnheader">Power</span>
                <span className="hv-cell" role="columnheader">Guest OS</span>
                <span className="hv-cell" role="columnheader">IP</span>
                <span className="hv-cell" role="columnheader">Load</span>
                <span className="hv-cell" role="columnheader">Datastore</span>
                <span className="hv-cell hv-act" role="columnheader">Monitoring</span>
              </div>
              {filtered.length === 0 && (
                <div className="hv-empty"><Icon name="search" size={16} />No virtual machine matches {query ? "that search" : "this filter"}.</div>
              )}
              {filtered.map((v) => (
                <VmRow key={v.moid} vm={v} target={monitored[v.moid]} picked={selected.has(v.moid)}
                  busy={busy} onToggle={() => toggle(v.moid)} onMonitor={() => doMonitor([v.moid])}
                  onStop={(name) => doStop(v.moid, name)} onClearHistory={doClearHistory} />
              ))}
            </div>
          </div>

          {stats && (stats.powered_off > 0 || stats.templates > 0) && (
            <p className="hint-text hv-foot-note">
              <Icon name="info" size={13} />
              {stats.powered_off > 0 && `${plural(stats.powered_off, "machine")} powered off`}
              {stats.powered_off > 0 && stats.templates > 0 && " · "}
              {stats.templates > 0 && `${plural(stats.templates, "template")} (never monitored — they have no running state)`}
            </p>
          )}
        </>
      )}

      {connected && !inventory && !refreshing && (
        <div className="hv-empty-state">
          <Icon name="refresh" size={16} />
          <span>Connected to {conn?.host}. Read the inventory to list its hosts and virtual machines.</span>
          <button className="btn small" onClick={doRefresh} disabled={busy}><Icon name="refresh" size={14} />Read now</button>
        </div>
      )}
    </div>
  );
}

/** The two ways back from "monitored", shared by a host card and a VM row. */
function MonitorActions({ target, busy, onStop, onClearHistory }: {
  target: string;
  busy: boolean;
  onStop: (name: string) => void;
  onClearHistory: (name: string) => void;
}) {
  return (
    <>
      <span className="hv-mon" title={`Target “${target}” is polled on the dashboard`}>
        <Icon name="check-circle" size={13} /><span className="hv-mon-name">{target}</span>
      </span>
      <button className="icon-btn hv-icon" onClick={() => onClearHistory(target)} disabled={busy}
        title={`Clear the history of ${target} — the device stays monitored`}
        aria-label={`Clear the history of ${target}`}>
        <Icon name="trash" size={14} />
      </button>
      <button className="icon-btn hv-icon danger" onClick={() => onStop(target)} disabled={busy}
        title={`Stop monitoring ${target} — removes the target and its history`}
        aria-label={`Stop monitoring ${target}`}>
        <Icon name="x" size={14} />
      </button>
    </>
  );
}

function HostCard({ host: h, target, busy, onMonitor, onStop, onClearHistory }: {
  host: HypervisorHost;
  target?: string;
  busy: boolean;
  onMonitor: () => void;
  onStop: (name: string) => void;
  onClearHistory: (name: string) => void;
}) {
  const tone = h.maintenance ? "warn" : hostStateTone(h.connection_state);
  const state = h.maintenance ? "maintenance" : h.connection_state;
  return (
    <div className="hv-host">
      <div className="hv-host-head">
        <span className="hv-host-name"><Icon name="server" size={14} />{h.name}</span>
        <span className={`hv-state ${tone}`}><span className="dot" />{state.replace(/([A-Z])/g, " $1").toLowerCase()}</span>
        <span className="hv-host-ver">{h.version ? `ESXi ${h.version}` : h.product}</span>
      </div>
      <div className="hv-host-meters">
        <Meter pct={h.cpu_pct}
          sub={h.cpu_capacity_ghz != null ? `${h.cpu_usage_ghz ?? 0} / ${h.cpu_capacity_ghz} GHz` : `${h.cpu_cores ?? "—"} cores`}
          tone="cpu" />
        <Meter pct={h.mem_pct}
          sub={h.mem_total_mb != null ? `${fmtMem(h.mem_usage_mb)} / ${fmtMem(h.mem_total_mb)}` : "—"}
          tone="mem" />
      </div>
      <div className="hv-host-facts">
        <span><em>cores</em><b>{h.cpu_cores ?? "—"} × {h.cpu_mhz ? `${h.cpu_mhz} MHz` : "—"}</b></span>
        <span><em>VMs</em><b>{h.vm_count}</b></span>
        <span><em>uptime</em><b>{fmtUptime(h.uptime_seconds)}</b></span>
        {(h.ballooned_mb ?? 0) > 0 && <span className="hv-warn-fact"><em>ballooning</em><b>{fmtMem(h.ballooned_mb)}</b></span>}
        {(h.swapped_mb ?? 0) > 0 && <span className="hv-warn-fact"><em>swapped</em><b>{fmtMem(h.swapped_mb)}</b></span>}
      </div>
      {(h.model || h.vendor) && <div className="hv-host-model">{[h.vendor, h.model].filter(Boolean).join(" · ")}</div>}
      <div className="hv-host-acts">
        {target ? (
          <MonitorActions target={target} busy={busy} onStop={onStop} onClearHistory={onClearHistory} />
        ) : (
          <button className="btn small ghost hv-add" onClick={onMonitor} disabled={busy}
            title={`Monitor ${h.name} as a target`}>
            <Icon name="plus" size={14} /><span className="hv-add-label">Monitor host</span>
          </button>
        )}
      </div>
    </div>
  );
}

function VmRow({ vm: v, target, picked, busy, onToggle, onMonitor, onStop, onClearHistory }: {
  vm: HypervisorVm;
  target?: string;
  picked: boolean;
  busy: boolean;
  onToggle: () => void;
  onMonitor: () => void;
  onStop: (name: string) => void;
  onClearHistory: (name: string) => void;
}) {
  const toolsStale = v.power_state === "poweredOn" && v.tools_running !== "" && v.tools_running !== "guestToolsRunning";
  return (
    <div className={`hv-row ${picked ? "sel" : ""} ${v.template ? "tpl" : ""}`} role="row">
      <span className="hv-cell dis-check">
        <input type="checkbox" checked={picked && !target} onChange={onToggle} disabled={v.template || Boolean(target) || busy}
          aria-label={`Select ${v.name}`}
          title={v.template ? "A template has no running state to monitor" : undefined} />
      </span>
      <span className="hv-cell hv-name">
        <span className="hv-name-text" title={v.guest_os || v.name}>{v.name}</span>
        <span className="hv-spec">
          {v.cpu_cores ?? "—"} vCPU · {fmtMem(v.mem_mb)}
          {v.power_state === "poweredOn" && v.uptime_seconds != null && ` · up ${fmtUptime(v.uptime_seconds)}`}
          {v.template && <span className="hv-tpl">template</span>}
          {toolsStale && <span className="hv-tools" title={`VMware Tools: ${v.tools_running}`}>stale tools</span>}
        </span>
      </span>
      <span className="hv-cell">{v.host || "—"}</span>
      <span className="hv-cell">
        <span className={`hv-power ${powerTone(v.power_state)}`}><span className="dot" />{powerLabel(v.power_state)}</span>
      </span>
      <span className="hv-cell hv-guest" title={v.guest_os}>{v.guest_os || v.guest_hostname || "—"}</span>
      <span className="hv-cell mono hv-ip" title={v.ips.join(", ")}>{v.ips[0] || "—"}</span>
      <span className="hv-cell hv-load">
        <span className="hv-load-row">
          <em>CPU</em>
          <span className="hv-track cpu"><i style={{ width: `${clampPct(v.cpu_pct)}%` }} /></span>
          <b>{fmtPct(v.cpu_pct)}</b>
        </span>
        <span className="hv-load-row">
          <em>RAM</em>
          <span className="hv-track mem"><i style={{ width: `${clampPct(v.mem_pct)}%` }} /></span>
          <b>{fmtPct(v.mem_pct)}</b>
        </span>
      </span>
      <span className="hv-cell hv-dstore" title={v.datastores.join(", ")}>{v.datastore || "—"}</span>
      <span className="hv-cell hv-act">
        {target ? (
          <MonitorActions target={target} busy={busy} onStop={onStop} onClearHistory={onClearHistory} />
        ) : (
          <button className="btn small ghost hv-add" onClick={onMonitor} disabled={v.template || busy}
            title={`Monitor ${v.name}`}>
            <Icon name="plus" size={14} /><span className="hv-add-label">Monitor</span>
          </button>
        )}
      </span>
    </div>
  );
}
