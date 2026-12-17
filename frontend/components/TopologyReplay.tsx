"use client";

import { useEffect, useMemo, useState, type ReactNode } from "react";
import Icon from "@/components/Icon";
import { fetchIncidentReplay, type IncidentReplay, type ReplayEvent, type ReplayTarget, type TopoNode } from "@/lib/api";

const PLAYBACK_SPEED = 60;
const PAGE_SIZE = 50;
const time = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], {
  hour: "2-digit", minute: "2-digit", second: "2-digit",
});

export function useTopologyReplay(enabled: boolean) {
  const [data, setData] = useState<IncidentReplay | null>(null);
  const [error, setError] = useState(false);
  const [request, setRequest] = useState(0);
  const [at, setAt] = useState(0);
  const [playing, setPlaying] = useState(false);

  useEffect(() => {
    setData(null);
    setPlaying(false);
    setError(false);
    if (!enabled) return;
    const controller = new AbortController();
    fetchIncidentReplay(controller.signal).then(result => {
      if (controller.signal.aborted) return;
      setAt(result.start);
      setData(result);
    }).catch(() => {
      if (!controller.signal.aborted) setError(true);
    });
    return () => controller.abort();
  }, [enabled, request]);

  useEffect(() => {
    if (!enabled || !data || !playing) return;
    let last = performance.now();
    let position = at;
    const timer = window.setInterval(() => {
      const current = performance.now();
      position = Math.min(data.end, position + (current - last) * PLAYBACK_SPEED / 1000);
      last = current;
      setAt(position);
      if (position === data.end) setPlaying(false);
    }, 100);
    return () => window.clearInterval(timer);
    // The timer owns its position until playback pauses or the user seeks.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, data, playing]);

  function seek(ts: number) {
    setPlaying(false);
    setAt(ts);
  }

  function toggle() {
    if (!data) return;
    if (!playing && at >= data.end) setAt(data.start);
    setPlaying(!playing);
  }

  return { data, error, at, playing, seek, toggle, retry: () => setRequest(value => value + 1) };
}

export function replayFrame(data: IncidentReplay | null, at: number): Map<string, ReplayTarget> {
  const frame = new Map<string, ReplayTarget>();
  if (!data) return frame;
  for (const target of data.targets) {
    frame.set(target.name, { ...target, ports: target.ports.map(port => ({ ...port })) });
  }
  for (const event of data.events) {
    if (event.ts > at) break;
    const target = frame.get(event.target);
    if (event.type === "target" && target) target.status = event.status;
    if (event.type === "port" && target) {
      const port = target.ports.find(item => item.key === event.port);
      if (port) port.status = event.status;
    }
  }
  return frame;
}

export function replayBindings(nodes: TopoNode[], targets: Pick<ReplayTarget, "address" | "name">[]): Map<string, string> {
  const byAddress = new Map<string, string | null>();
  for (const target of targets) {
    const address = target.address.trim().toLowerCase();
    if (address) byAddress.set(address, byAddress.has(address) ? null : target.name);
  }
  const bindings = new Map<string, string>();
  for (const node of nodes) {
    const target = node.target || byAddress.get(node.address?.trim().toLowerCase() ?? "");
    if (target) bindings.set(node.id, target);
  }
  return bindings;
}

type Playback = ReturnType<typeof useTopologyReplay>;

export function ReplayTimeline({ playback, onJump }: { playback: Playback; onJump: (event: ReplayEvent) => void }) {
  const { data, error, at, playing, seek, toggle, retry } = playback;
  if (!data) return <section className="replay-timeline" aria-label="Incident Replay">
    {error ? <div className="replay-toolbar">
      <p role="alert">Could not load incident history.</p>
      <button className="btn small ghost" onClick={retry}>Retry</button>
    </div> : <p role="status">Loading the last hour of incident history…</p>}
  </section>;

  const previous = data.events.findLast(event => event.ts < at);
  const next = data.events.find(event => event.ts > at);
  return <section className="replay-timeline" aria-label="Incident Replay timeline">
    <div className="replay-toolbar">
      <div className="replay-transport" role="group" aria-label="Playback controls">
        <button className="btn small" onClick={toggle}>
          <Icon name={playing ? "pause" : "play"} size={14} />{playing ? "Pause" : "Play"}
        </button>
        <button className="btn small ghost" disabled={!previous} onClick={() => previous && onJump(previous)}>Previous event</button>
        <button className="btn small ghost" disabled={!next} onClick={() => next && onJump(next)}>Next event</button>
      </div>
      <span className="replay-position"><time className="mono" dateTime={new Date(at * 1000).toISOString()}>{time(at)}</time> · 60× playback</span>
    </div>
    <input type="range" min={0} max={data.end - data.start} step="any"
      value={at - data.start} aria-label="Replay position" aria-valuetext={time(at)}
      onChange={event => seek(data.start + Number(event.target.value))} />
    <div className="replay-range mono"><span>{time(data.start)}</span><span>{time(data.end)}</span></div>
    <p className="hint">Last hour on the current map. Red badges count down ports from the current watchlist.</p>
  </section>;
}

type EventFilter = "all" | "target" | "port" | "alert";

function description(event: ReplayEvent) {
  if (event.type === "alert") return event.message;
  if (event.type === "port") {
    const state = event.status === "unknown" ? "state unavailable" : `link ${event.status}`;
    return `${event.target} · ${event.role} · ${event.port} · ${state}`;
  }
  const state = event.status === "paused" ? "monitoring paused" : `check reported ${event.status}`;
  return `${event.target} · ${state}`;
}

export function ReplayEvents({ data, at, mappedTargets, selected, onJump, impact }: {
  data: IncidentReplay | null;
  at: number;
  mappedTargets: Set<string>;
  selected: { label: string; reading?: ReplayTarget } | null;
  onJump: (event: ReplayEvent) => void;
  impact?: ReactNode;
}) {
  const [filter, setFilter] = useState<EventFilter>("all");
  const [limit, setLimit] = useState(PAGE_SIZE);
  const events = useMemo(() => (data?.events ?? []).flatMap((event, index) => {
    const category = event.type === "alert" && event.kind.startsWith("port:") ? "port" : event.type;
    return filter === "all" || category === filter ? [{ event, category, index }] : [];
  }), [data, filter]);

  return <aside className="topo-side replay-side" aria-label="Incident events">
    {impact}
    {selected && <section className="ts-sec replay-device">
      <h3>{selected.label}</h3>
      <p className="hint">Device state · {selected.reading?.status ?? "unknown"}</p>
      {!!selected.reading?.ports.length && <ul>
        {selected.reading.ports.map(port => <li key={port.key}>
          <span>{port.role} · {port.key}</span><span className={`badge ${port.status}`}>{port.status}</span>
        </li>)}
      </ul>}
    </section>}
    {data && <section className="ts-sec">
      <div className="replay-events-head">
        <h3>Incident events <span className="mono">{events.length}</span></h3>
        <select className="select" aria-label="Filter incident events" value={filter}
          onChange={event => { setFilter(event.target.value as EventFilter); setLimit(PAGE_SIZE); }}>
          <option value="all">All events</option>
          <option value="target">Target changes</option>
          <option value="port">Watched ports</option>
          <option value="alert">Alerts</option>
        </select>
      </div>
      {events.length ? <ol className="replay-events">
        {events.slice(0, limit).map(({ event, category, index }) => (
          <li key={index}>
            <button type="button" className="replay-event" data-past={event.ts <= at} aria-current={event.ts === at ? "time" : undefined}
              onClick={() => onJump(event)}>
              <span className="replay-event-meta">
                <time className="mono" dateTime={new Date(event.ts * 1000).toISOString()}>{time(event.ts)}</time>
                <span>{event.type === "alert" && category === "port" ? "Port alert" : category === "port" ? "Port" : category === "target" ? "Target" : "Alert"}</span>
                {!mappedTargets.has(event.target) && <span>Off map</span>}
              </span>
              <span>{description(event)}</span>
            </button>
          </li>
        ))}
      </ol> : <p className="hint">{filter === "all" ? "No incident events recorded in this hour." : "No events match this filter."}</p>}
      {events.length > limit && <button className="btn small ghost" onClick={() => setLimit(limit + PAGE_SIZE)}>Show more events</button>}
    </section>}
  </aside>;
}
