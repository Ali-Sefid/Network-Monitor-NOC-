"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import HistoryChart from "@/components/HistoryChart";
import Icon, { TYPE_ICON } from "@/components/Icon";
import { fetchHistory, type Alert, type IloExtra, type Sample, type Target } from "@/lib/api";

const HISTORY_POLL_MS = 5000;
const ROTATE_OPTIONS = [5000, 8000, 15000, 30000];

function statusOf(t: Target): "up" | "down" | "paused" | "unknown" {
  return t.paused ? "paused" : !t.latest ? "unknown" : t.latest.up ? "up" : "down";
}

function iloMetric(t: Target): { value: string; unit: string } | null {
  const extra = t.latest?.extra as IloExtra | null | undefined;
  if (extra?.power_watts != null) return { value: extra.power_watts.toFixed(0), unit: "W" };
  if (extra?.max_temperature_c != null) return { value: extra.max_temperature_c.toFixed(0), unit: "°C" };
  return null;
}

function bigMetric(t: Target): { value: string; unit: string } {
  const s = t.latest;
  if (!s) return { value: "—", unit: "" };
  if (t.type === "host" || t.type === "snmp" || t.type === "vmware") return { value: s.cpu?.toFixed(0) ?? "—", unit: "% CPU" };
  if (t.type === "ilo") {
    const metric = iloMetric(t);
    if (metric) return metric;
  }
  if (t.type === "http") return { value: s.status_code?.toString() ?? "—", unit: s.latency_ms != null ? `${s.latency_ms.toFixed(0)} ms` : "HTTP" };
  return { value: s.latency_ms?.toFixed(1) ?? "—", unit: "ms" };
}

function tileMetric(t: Target): string {
  const s = t.latest;
  if (!s) return "—";
  if (t.type === "host" || t.type === "snmp" || t.type === "vmware") return s.cpu != null ? `${s.cpu.toFixed(0)}%` : "—";
  if (t.type === "ilo") {
    const metric = iloMetric(t);
    if (metric) return `${metric.value}${metric.unit}`;
  }
  if (t.type === "http") return s.status_code?.toString() ?? "—";
  return s.latency_ms != null ? `${s.latency_ms.toFixed(0)}ms` : "—";
}

function BigSignal({ up, latency }: { up: boolean; latency: number | null }) {
  const lit = !up ? 0 : latency == null ? 3 : latency < 50 ? 5 : latency < 120 ? 4 : latency < 250 ? 3 : latency < 500 ? 2 : 1;
  const heights = [16, 26, 36, 46, 56];
  return (
    <div className={`wr-signal ${up ? "" : "down"}`}>
      {heights.map((h, i) => <span key={i} style={{ height: h, opacity: i < lit ? 0.95 : 0.16 }} />)}
    </div>
  );
}

function BigGauge({ pct }: { pct: number | null }) {
  const r = 40;
  const c = 2 * Math.PI * r;
  const clamped = pct == null ? 0 : Math.max(0, Math.min(100, pct));
  return (
    <div className={`wr-gauge ${pct == null ? "empty" : ""}`} title={pct == null ? "No CPU reading" : `CPU ${Math.round(clamped)}%`}>
      <svg width="96" height="96" viewBox="0 0 96 96">
        <circle className="track" cx="48" cy="48" r={r} fill="none" strokeWidth="8" />
        {pct != null && (
          <circle className="val" cx="48" cy="48" r={r} fill="none" strokeWidth="8"
            strokeDasharray={c} strokeDashoffset={c * (1 - clamped / 100)} />
        )}
      </svg>
      <span className="gtxt">{pct == null ? "—" : <>{Math.round(clamped)}<small>%</small></>}</span>
    </div>
  );
}

export default function WarRoom({
  targets, active, connected, onExit,
}: { targets: Target[]; active: Alert[]; connected: boolean; onExit: () => void }) {
  const rootRef = useRef<HTMLDivElement>(null);
  const [spotName, setSpotName] = useState<string | null>(null);
  const [rotateMs, setRotateMs] = useState(8000);
  const [paused, setPaused] = useState(false);
  const [showChart, setShowChart] = useState(true);
  const [isFs, setIsFs] = useState(false);
  const [now, setNow] = useState<Date | null>(null);
  const [history, setHistory] = useState<Sample[]>([]);

  const names = useMemo(() => targets.map((t) => t.name), [targets]);
  const namesKey = names.join("|");
  const namesRef = useRef(names);
  namesRef.current = names;

  const spot = targets.find((t) => t.name === spotName) ?? targets[0] ?? null;
  const upCount = targets.filter((t) => statusOf(t) === "up").length;
  const downCount = targets.filter((t) => statusOf(t) === "down").length;
  const pausedCount = targets.filter((t) => t.paused).length;
  const isGauge = spot?.type === "host" || spot?.type === "snmp" || spot?.type === "vmware";

  // live clock (hydration-safe)
  useEffect(() => {
    const tick = () => setNow(new Date());
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);

  // lock background scroll while the wall display is open
  useEffect(() => {
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => { document.body.style.overflow = prev; };
  }, []);

  // seed the spotlight so the first rotation tick advances visibly
  useEffect(() => {
    if (spotName === null && targets.length > 0) setSpotName(targets[0].name);
  }, [targets, spotName]);

  // auto-rotate the spotlight; re-init only when the target set / speed / pause changes
  useEffect(() => {
    if (paused || namesRef.current.length <= 1) return;
    const id = setInterval(() => {
      const list = namesRef.current;
      setSpotName((cur) => {
        const idx = list.indexOf(cur ?? "");
        return list[(idx + 1) % list.length] ?? cur;
      });
    }, rotateMs);
    return () => clearInterval(id);
  }, [paused, rotateMs, namesKey]);

  // spotlight history (its own fetch so the chart stays live as rotation moves)
  useEffect(() => {
    if (!spot) { setHistory([]); return; }
    let cancelled = false;
    let seq = 0;
    setHistory([]);
    const load = async () => {
      const mine = ++seq;
      try {
        const h = await fetchHistory(spot.name, 30);
        if (!cancelled && mine === seq) setHistory(h.samples);
      } catch {
        if (!cancelled && mine === seq) setHistory([]);
      }
    };
    load();
    const id = setInterval(load, HISTORY_POLL_MS);
    return () => { cancelled = true; clearInterval(id); };
  }, [spot?.name]);

  // fullscreen state sync + graceful toggle
  useEffect(() => {
    const onChange = () => setIsFs(Boolean(document.fullscreenElement));
    document.addEventListener("fullscreenchange", onChange);
    return () => document.removeEventListener("fullscreenchange", onChange);
  }, []);

  const toggleFullscreen = useCallback(async () => {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await rootRef.current?.requestFullscreen();
    } catch {
      /* embedded / denied contexts: stay windowed, no crash */
    }
  }, []);

  // Esc: leave fullscreen first, then exit the war room
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
      else onExit();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onExit]);

  const metric = spot ? bigMetric(spot) : { value: "—", unit: "" };
  const spotStatus = spot ? statusOf(spot) : "unknown";
  const tickerDur = Math.max(20, active.length * 9);

  return (
    <div className="warroom" ref={rootRef} role="dialog" aria-label="War room wall display" aria-modal="true">
      <div className="wr-bg" aria-hidden="true">
        <span className="wr-blob b1" /><span className="wr-blob b2" /><span className="wr-blob b3" />
        <span className="wr-grid" /><span className="wr-scan" /><span className="wr-vignette" />
      </div>

      <div className="wr-content">
        <header className="wr-top">
          <div className="wr-brand">
            <span className="wr-orb"><Icon name="network" size={24} strokeWidth={2} /></span>
            <div>
              <div className="wr-title">WAR ROOM</div>
              <div className="wr-sub">Network Operations · wall display</div>
            </div>
          </div>
          <div className="wr-spacer" />
          <span className={`live-pill ${connected ? "on" : "off"}`}>
            <span className={`dot ${connected ? "" : "err"}`} />{connected ? "LIVE" : "OFFLINE"}
          </span>
          <div className="wr-clock">
            <div className="wr-time">{now ? now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "--:--:--"}</div>
            <div className="wr-date">{now ? now.toLocaleDateString([], { weekday: "short", day: "2-digit", month: "short", year: "numeric" }) : ""}</div>
          </div>
          <button className="btn small wr-exit" onClick={onExit}><Icon name="x" size={15} />Exit</button>
        </header>

        <div className="wr-kpis">
          <div className="wr-kpi k-up"><span className="k-glow" /><div className="k-label"><Icon name="arrow-up" size={16} />Up</div><div className="k-n">{upCount}</div><div className="k-foot">reachable now</div></div>
          <div className="wr-kpi k-down"><span className="k-glow" /><div className="k-label"><Icon name="arrow-down" size={16} />Down</div><div className="k-n">{downCount}</div><div className="k-foot">{downCount > 0 ? "needs attention" : "all healthy"}</div></div>
          <div className="wr-kpi k-alert"><span className="k-glow" /><div className="k-label"><Icon name="bell" size={16} />Alerts</div><div className="k-n">{active.length}</div><div className="k-foot">{active.length > 0 ? "firing now" : "all clear"}</div></div>
          <div className="wr-kpi k-total"><span className="k-glow" /><div className="k-label"><Icon name="grid" size={16} />Targets</div><div className="k-n">{targets.length}</div><div className="k-foot">{pausedCount ? `${pausedCount} paused` : "monitored"}</div></div>
        </div>

        <div className="wr-main">
          <section className={`wr-spotlight glass t-${spot?.type ?? "ping"}`}>
            {spot ? (
              <>
                <div className="wr-spot-head">
                  <span className="wr-spot-ico"><Icon name={TYPE_ICON[spot.type] ?? "activity"} size={24} /></span>
                  <div className="wr-spot-id">
                    <div className="wr-spot-name">{spot.name}</div>
                    <div className="wr-spot-addr">{spot.address} · {spot.type}</div>
                  </div>
                  <span className={`badge ${spotStatus}`}><span className="bdot" />{spotStatus}</span>
                  <span className="wr-spot-tag"><Icon name="refresh" size={12} />SPOTLIGHT</span>
                </div>
                <div className="wr-progress">
                  <span
                    key={`${spot.name}-${rotateMs}-${paused}`}
                    style={{ animationDuration: `${rotateMs}ms`, animationPlayState: paused || targets.length <= 1 ? "paused" : "running" }}
                  />
                </div>
                <div className="wr-spot-body">
                  <div className="wr-spot-metric">
                    <span className="m-n">{metric.value}</span>
                    <span className="m-u">{metric.unit}</span>
                  </div>
                  {spot.paused ? <span className="hint">Last recorded reading</span> : isGauge
                    ? <BigGauge pct={spot.latest?.cpu ?? null} />
                    : <BigSignal up={spotStatus === "up"} latency={spot.latest?.latency_ms ?? null} />}
                </div>
                {showChart && (
                  <div className="wr-spot-chart">
                    <HistoryChart samples={history} type={spot.type} />
                  </div>
                )}
              </>
            ) : (
              <div className="empty"><span className="e-ico"><Icon name="grid" size={22} /></span>No targets to display — add some in Manage.</div>
            )}
          </section>

          <section className="wr-tiles">
            <div className="wr-tiles-head"><Icon name="grid" size={16} />ALL TARGETS<span className="cnt">{targets.length}</span></div>
            <div className="wr-tile-grid">
              {targets.map((t) => {
                const st = statusOf(t);
                return (
                  <button
                    key={t.name}
                    className={`wr-tile t-${t.type} ${st} ${t.name === spot?.name ? "active" : ""}`}
                    onClick={() => setSpotName(t.name)}
                    aria-pressed={t.name === spot?.name}
                  >
                    <span className="wt-top"><span className="wt-dot" /><span className="wt-name">{t.name}</span></span>
                    <span className="wt-bottom"><span className="wt-type"><Icon name={TYPE_ICON[t.type] ?? "activity"} size={13} />{t.type}</span><span className="wt-metric">{t.paused ? "Paused" : tileMetric(t)}</span></span>
                  </button>
                );
              })}
              {targets.length === 0 && <div className="wr-tiles-empty">No targets configured.</div>}
            </div>
          </section>
        </div>

        <footer className="wr-bottom">
          <div className={`wr-ticker ${active.length ? "alerting" : "nominal"}`}>
            <span className="wr-ticker-label">
              <Icon name={active.length ? "alert-triangle" : "shield-check"} size={16} />
              {active.length ? "ACTIVE ALERTS" : "STATUS"}
            </span>
            <div className="wr-ticker-view">
              {active.length === 0 ? (
                <div className="wr-ticker-static">{upCount} targets reachable{pausedCount ? ` · ${pausedCount} paused` : ""} · no active alerts</div>
              ) : (
                <div className="wr-ticker-track" style={{ animationDuration: `${tickerDur}s` }}>
                  {[...active, ...active].map((a, i) => (
                    <span className="wr-tick" key={`${a.id}-${i}`}><Icon name="alert-triangle" size={14} />{a.message}</span>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="wr-controls">
            <div className="wr-ctl">
              <span className="wr-ctl-label">Rotate</span>
              <div className="select-wrap">
                <select value={rotateMs} onChange={(e) => setRotateMs(Number(e.target.value))} aria-label="Spotlight rotation speed">
                  {ROTATE_OPTIONS.map((ms) => <option key={ms} value={ms}>{ms / 1000}s</option>)}
                </select>
                <span className="chev"><Icon name="chevron-down" size={16} /></span>
              </div>
            </div>
            <button className="btn ghost small" onClick={() => setPaused((p) => !p)} aria-pressed={paused}>
              <Icon name={paused ? "play" : "pause"} size={15} />{paused ? "Resume" : "Pause"}
            </button>
            <button className={`btn ghost small ${showChart ? "on" : ""}`} onClick={() => setShowChart((s) => !s)} aria-pressed={showChart}>
              <Icon name="activity" size={15} />Chart
            </button>
            <button className="btn ghost small" onClick={toggleFullscreen}>
              <Icon name={isFs ? "minimize" : "maximize"} size={15} />{isFs ? "Window" : "Fullscreen"}
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}
