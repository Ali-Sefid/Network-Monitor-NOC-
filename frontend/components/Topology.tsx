"use client";

import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as RPointerEvent } from "react";
import Icon from "@/components/Icon";
import DeviceInventoryPanel from "@/components/DeviceInventoryPanel";
import TopologyBaselines from "@/components/TopologyBaselines";
import SwitchPortInventory from "@/components/SwitchPortInventory";
import HandoverReport from "@/components/HandoverReport";
import ServiceImpact, { ReplayServiceImpact } from "@/components/ServiceImpact";
import { ReplayEvents, ReplayTimeline, replayBindings, replayFrame, useTopologyReplay } from "@/components/TopologyReplay";
import type { Notify } from "@/components/Toast";
import {
  autoTopology, clearTopology, fetchServices, fetchTopology, saveTopology,
  type MonitoredService, type ReplayEvent, type Target, type TopoGraph, type TopoLink, type TopoLinkKind, type TopoNode, type TopoNodeType, type TopoStatus,
} from "@/lib/api";
import {
  DEFAULT_CONTROLS, LINK_COLOR, LINK_KINDS, LINK_LABEL, NODE_ICON, NODE_LABEL, NODE_TYPES,
  STATUS_COLOR, TYPE_COLOR, buildSvg, clamp, computeLayout, download, downloadPng, fitView,
  linkColor, linkGeometry, nodeColor, randomize,
  type ColorMode, type LayoutKind, type TopoControls, type View,
} from "@/lib/topology";

const uid = () => Math.random().toString(36).slice(2, 12);
const STORE_KEY = "aurora-topo-controls";
const WHEEL_ZOOM_RATE = 0.0009;
const MAX_WHEEL_DELTA = 100;
const BUTTON_ZOOM_FACTOR = 1.15;

const TARGET_DEVICE: Record<string, TopoNodeType> = {
  ping: "generic", http: "cloud", host: "server", snmp: "switch", service: "service",
};

type Sel = { kind: "node" | "link"; id: string } | null;
type Drag =
  | { kind: "pan"; sx: number; sy: number; ox: number; oy: number; moved: boolean }
  | { kind: "node"; id: string; sx: number; sy: number; ox: number; oy: number; moved: boolean };

function mergeLive(g: TopoGraph, targets: Target[]): TopoGraph {
  const byName = new Map(targets.map((t) => [t.name, t]));
  return {
    ...g,
    nodes: g.nodes.map((n) => {
      const t = n.target ? byName.get(n.target) : undefined;
      if (t?.paused) return { ...n, status: "paused" as const, latency_ms: null };
      if (!t || !t.latest) return { ...n, status: "unknown" as const, latency_ms: null };
      return { ...n, status: t.latest.up ? ("up" as const) : ("down" as const), latency_ms: t.latest.latency_ms };
    }),
  };
}

function stripLive(g: TopoGraph): TopoGraph {
  return {
    revision: g.revision,
    nodes: g.nodes.map((n) => ({
      id: n.id, label: n.label, type: n.type, target: n.target ?? null,
      address: n.address ?? "", x: n.x, y: n.y, meta: n.meta ?? {}, inventory: n.inventory,
    })),
    links: g.links,
  };
}

/** Read-only facts about how a device was learned, shown in the inspector. */
function provenance(meta: Record<string, unknown> | undefined): Array<[string, string]> {
  if (!meta) return [];
  const rows: Array<[string, string]> = [];
  const text = (k: string) => (typeof meta[k] === "string" ? (meta[k] as string).trim() : "");
  const learned = (["cdp", "lldp"] as const).filter((k) => meta[k]).map((k) => k.toUpperCase());
  const queried = (["cdp", "lldp"] as const).filter((k) => meta[`${k}_queried`]).map((k) => k.toUpperCase());
  if (queried.length) rows.push(["Queried over", queried.join(" + ")]);
  if (learned.length) rows.push(["Learned via", learned.join(" + ")]);
  if (meta.discovered) rows.push(["Learned via", "Subnet sweep"]);
  if (Array.isArray(meta.reported_by) && meta.reported_by.length) {
    rows.push(["Reported by", meta.reported_by.filter((d) => typeof d === "string").join(", ")]);
  }
  if (text("platform")) rows.push(["Platform", text("platform")]);
  if (text("version")) rows.push(["Software", text("version")]);
  if (text("sys_desc")) rows.push(["Description", text("sys_desc")]);
  if (text("chassis_id")) rows.push(["Chassis ID", text("chassis_id")]);
  if (Array.isArray(meta.capabilities) && meta.capabilities.length) {
    rows.push(["Capabilities", meta.capabilities.filter((c) => typeof c === "string").join(", ")]);
  }
  return rows;
}

const EMPTY: TopoGraph = { nodes: [], links: [] };

export default function Topology({
  open, onClose, notify, targets,
}: { open: boolean; onClose: () => void; notify: Notify; targets: Target[] }) {
  const [graph, setGraph] = useState<TopoGraph>(EMPTY);
  const [controls, setControls] = useState<TopoControls>(DEFAULT_CONTROLS);
  const [view, setView] = useState<View>({ x: 0, y: 0, k: 1 });
  const [sel, setSel] = useState<Sel>(null);
  const [mode, setMode] = useState<"select" | "connect">("select");
  const [linkFrom, setLinkFrom] = useState<string | null>(null);
  const [cursor, setCursor] = useState<{ x: number; y: number } | null>(null);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [addOpen, setAddOpen] = useState(false);
  const [addTarget, setAddTarget] = useState("");
  const [addType, setAddType] = useState<TopoNodeType>("router");
  const [confirmClear, setConfirmClear] = useState(false);
  const [includeDiscovered, setIncludeDiscovered] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [services, setServices] = useState<MonitoredService[]>([]);
  const [serviceError, setServiceError] = useState(false);
  const [serviceReload, setServiceReload] = useState(0);
  const [selectedService, setSelectedService] = useState<number | null>(null);
  const playback = useTopologyReplay(open && replaying);

  const wrapRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const dragRef = useRef<Drag | null>(null);
  const viewRef = useRef(view);
  viewRef.current = view;
  const graphRef = useRef(graph);
  graphRef.current = graph;
  const liveView = useRef(view);

  const fit = useCallback((g: TopoGraph) => {
    const el = wrapRef.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    setView(fitView(g.nodes, r.width, r.height));
  }, []);

  useEffect(() => {
    if (!open) return;
    const request = new AbortController();
    setServiceError(false);
    fetchServices(request.signal).then(result => {
      if (!request.signal.aborted) setServices(result);
    }).catch(() => {
      if (!request.signal.aborted) setServiceError(true);
    });
    return () => request.abort();
  }, [open, serviceReload]);

  const removeSelected = useCallback(() => {
    setSel((cur) => {
      if (!cur) return null;
      if (cur.kind === "node") {
        setGraph((g) => ({
          ...g,
          nodes: g.nodes.filter((n) => n.id !== cur.id),
          links: g.links.filter((l) => l.source !== cur.id && l.target !== cur.id),
        }));
      } else {
        setGraph((g) => ({ ...g, links: g.links.filter((l) => l.id !== cur.id) }));
      }
      setDirty(true);
      return null;
    });
  }, []);

  // load saved graph + persisted style when opened
  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setLoaded(false); setSel(null); setLinkFrom(null); setDirty(false); setAddOpen(false); setConfirmClear(false);
    try {
      const raw = localStorage.getItem(STORE_KEY);
      if (raw) setControls({ ...DEFAULT_CONTROLS, ...JSON.parse(raw) });
    } catch { /* ignore corrupt prefs */ }
    (async () => {
      try {
        const g = await fetchTopology();
        if (cancelled) return;
        setGraph(g);
        fit(g);
      } catch {
        if (!cancelled) { setGraph(EMPTY); notify("Could not load the topology map", "error"); }
      } finally {
        if (!cancelled) setLoaded(true);
      }
    })();
    return () => { cancelled = true; };
  }, [open, fit, notify]);

  // live status from the dashboard's existing target poll (positions untouched)
  useEffect(() => {
    if (!open || !loaded) return;
    setGraph((g) => mergeLive(g, targets));
  }, [targets, open, loaded]);

  // persist style preferences
  useEffect(() => {
    if (!open) return;
    try { localStorage.setItem(STORE_KEY, JSON.stringify(controls)); } catch { /* quota / private mode */ }
  }, [controls, open]);

  // lock background scroll + Esc to exit
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (linkFrom) setLinkFrom(null);
        else if (addOpen) setAddOpen(false);
        else if (sel) setSel(null);
      }
      if (!replaying && (e.key === "Delete" || e.key === "Backspace") && sel) {
        const el = document.activeElement;
        if (el && (el.tagName === "INPUT" || el.tagName === "SELECT" || el.tagName === "TEXTAREA")) return;
        e.preventDefault();
        removeSelected();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, onClose, linkFrom, addOpen, sel, replaying]);

  const zoomAt = useCallback((px: number, py: number, factor: number) => {
    setView((v) => {
      const k = clamp(v.k * factor, 0.2, 3);
      if (k === v.k) return v;
      const scale = k / v.k;
      return { k, x: px - (px - v.x) * scale, y: py - (py - v.y) * scale };
    });
  }, []);

  // Scale by wheel travel so small trackpad events make small adjustments.
  useEffect(() => {
    if (!open) return;
    const el = svgRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      const mode = e.deltaMode;
      if (e.deltaY === 0) return;
      e.preventDefault();
      const r = el.getBoundingClientRect();
      const pixelsPerUnit = mode === WheelEvent.DOM_DELTA_LINE ? 16
        : mode === WheelEvent.DOM_DELTA_PAGE ? r.height : 1;
      const delta = clamp(e.deltaY * pixelsPerUnit, -MAX_WHEEL_DELTA, MAX_WHEEL_DELTA);
      zoomAt(e.clientX - r.left, e.clientY - r.top, Math.exp(-delta * WHEEL_ZOOM_RATE));
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [open, loaded, zoomAt]);

  const frame = useMemo(() => replayFrame(playback.data, playback.at), [playback.data, playback.at]);
  const boundTargets = replaying ? playback.data?.targets ?? targets : targets;
  const bindings = useMemo(() => replayBindings(graph.nodes, boundTargets), [graph.nodes, boundTargets]);
  const mappedTargets = useMemo(() => new Set(bindings.values()), [bindings]);
  const serviceStates = useMemo(() => {
    const states = new Map<string, TopoStatus>();
    if (replaying) {
      for (const [name, reading] of frame) states.set(name, reading.status);
    } else {
      for (const target of targets) {
        states.set(target.name, target.paused ? "paused" : !target.latest ? "unknown" : target.latest.up ? "up" : "down");
      }
    }
    return states;
  }, [replaying, frame, targets]);
  const selectedDependencies = useMemo(() => new Set(
    services.find(service => service.id === selectedService && !service.archived)?.targets ?? [],
  ), [services, selectedService]);

  function selectService(id: number) {
    const service = services.find(item => item.id === id);
    setSelectedService(selectedService === id ? null : id);
    if (!service || selectedService === id) return;
    const nodes = graph.nodes.filter(node => service.targets.includes(bindings.get(node.id) ?? ""));
    if (nodes.length) fit({ nodes, links: [] });
  }
  const nodes = useMemo(() => replaying ? graph.nodes.map(node => ({
    ...node, status: frame.get(bindings.get(node.id) ?? "")?.status ?? ("unknown" as const), latency_ms: null,
  })) : graph.nodes, [graph.nodes, replaying, frame, bindings]);
  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const selNode = sel?.kind === "node" ? byId.get(sel.id) ?? null : null;
  const nodeMeta = useMemo(() => provenance(selNode?.meta), [selNode]);
  const selLink = sel?.kind === "link" ? graph.links.find((l) => l.id === sel.id) ?? null : null;
  const upCount = nodes.filter((n) => n.status === "up").length;
  const downCount = nodes.filter((n) => n.status === "down").length;
  const pausedCount = nodes.filter((n) => n.status === "paused").length;
  const replayReady = Boolean(playback.data);

  useEffect(() => {
    if (replaying && loaded) fit(graphRef.current);
  }, [replaying, replayReady, loaded, fit]);

  const toggleReplay = () => {
    setSel(null);
    setLinkFrom(null);
    setAddOpen(false);
    setMode("select");
    if (replaying) setView(liveView.current);
    else liveView.current = view;
    setReplaying(!replaying);
  };

  const jumpToEvent = (event: ReplayEvent) => {
    playback.seek(event.ts);
    const node = nodes.find(item => bindings.get(item.id) === event.target);
    setSel(node ? { kind: "node", id: node.id } : null);
    const canvas = wrapRef.current;
    if (!node || !canvas) return;
    const { width, height } = canvas.getBoundingClientRect();
    setView(current => ({ ...current, x: width / 2 - node.x * current.k, y: height / 2 - node.y * current.k }));
  };

  const zoomBy = (factor: number) => {
    const el = wrapRef.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    zoomAt(r.width / 2, r.height / 2, factor);
  };

  const patchNode = (id: string, patch: Partial<TopoNode>) => {
    setGraph((g) => ({ ...g, nodes: g.nodes.map((n) => (n.id === id ? { ...n, ...patch } : n)) }));
    setDirty(true);
  };
  const patchLink = (id: string, patch: Partial<TopoLink>) => {
    setGraph((g) => ({ ...g, links: g.links.map((l) => (l.id === id ? { ...l, ...patch } : l)) }));
    setDirty(true);
  };

  const addLink = (source: string, target: string) => {
    if (source === target) return;
    const exists = graphRef.current.links.some(
      (l) => (l.source === source && l.target === target) || (l.source === target && l.target === source),
    );
    if (exists) { notify("Those devices are already connected", "info"); return; }
    const link: TopoLink = { id: uid(), source, target, kind: "ethernet", label: "", speed: "" };
    setGraph((g) => ({ ...g, links: [...g.links, link] }));
    setDirty(true);
    setSel({ kind: "link", id: link.id });
    notify("Link created — set its type in the inspector", "success");
  };

  const handleNodeClick = (id: string) => {
    if (mode === "connect") {
      if (!linkFrom) { setLinkFrom(id); setSel(null); }
      else if (linkFrom === id) setLinkFrom(null);
      else { addLink(linkFrom, id); setLinkFrom(null); }
    } else {
      setSel({ kind: "node", id });
      setAddOpen(false);
    }
  };

  const capture = (e: RPointerEvent) => {
    try { svgRef.current?.setPointerCapture(e.pointerId); } catch { /* inactive pointer: drag still works via bubbling */ }
  };
  const onNodeDown = (e: RPointerEvent, n: TopoNode) => {
    if (e.button !== 0) return;
    e.stopPropagation();
    if (replaying) { setSel({ kind: "node", id: n.id }); return; }
    capture(e);
    dragRef.current = { kind: "node", id: n.id, sx: e.clientX, sy: e.clientY, ox: n.x, oy: n.y, moved: false };
  };
  const onBgDown = (e: RPointerEvent) => {
    if (e.button !== 0) return;
    capture(e);
    dragRef.current = { kind: "pan", sx: e.clientX, sy: e.clientY, ox: view.x, oy: view.y, moved: false };
  };
  const onMove = (e: RPointerEvent) => {
    const d = dragRef.current;
    const r = svgRef.current?.getBoundingClientRect();
    if (linkFrom && r) {
      const v = viewRef.current;
      setCursor({ x: (e.clientX - r.left - v.x) / v.k, y: (e.clientY - r.top - v.y) / v.k });
    }
    if (!d) return;
    const dx = e.clientX - d.sx, dy = e.clientY - d.sy;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) d.moved = true;
    if (d.kind === "pan") setView((v) => ({ ...v, x: d.ox + dx, y: d.oy + dy }));
    else {
      const k = viewRef.current.k;
      const nx = d.ox + dx / k, ny = d.oy + dy / k;
      setGraph((g) => ({ ...g, nodes: g.nodes.map((nd) => (nd.id === d.id ? { ...nd, x: nx, y: ny } : nd)) }));
    }
  };
  const endDrag = (e: RPointerEvent) => {
    const d = dragRef.current;
    dragRef.current = null;
    try { svgRef.current?.releasePointerCapture(e.pointerId); } catch { /* not captured */ }
    if (!d) return;
    if (d.kind === "node") { if (d.moved) setDirty(true); else handleNodeClick(d.id); }
    else if (!d.moved) { setSel(null); setLinkFrom(null); setAddOpen(false); }
  };

  const addDevice = () => {
    const el = wrapRef.current;
    const r = el?.getBoundingClientRect();
    const v = viewRef.current;
    const cx = r ? (r.width / 2 - v.x) / v.k : 0;
    const cy = r ? (r.height / 2 - v.y) / v.k : 0;
    const jitter = () => (Math.random() * 2 - 1) * 40;
    let node: TopoNode;
    if (addTarget) {
      const t = targets.find((x) => x.name === addTarget);
      node = {
        id: uid(), label: t?.name ?? addTarget, type: TARGET_DEVICE[t?.type ?? "ping"] ?? "generic",
        target: addTarget, address: t?.address ?? "", x: cx + jitter(), y: cy + jitter(), meta: {},
      };
    } else {
      node = { id: uid(), label: NODE_LABEL[addType], type: addType, target: null, address: "", x: cx + jitter(), y: cy + jitter(), meta: {} };
    }
    setGraph((g) => ({ ...g, nodes: [...g.nodes, node] }));
    setDirty(true); setSel({ kind: "node", id: node.id }); setAddOpen(false); setMode("select");
    notify(`Added “${node.label}” — drag to position it`, "success");
  };

  const applyLayout = (kind: LayoutKind) => {
    setControls((c) => ({ ...c, layout: kind }));
    const nodes = computeLayout(kind, graphRef.current);
    const next = { ...graphRef.current, nodes };
    setGraph(next); setDirty(true); fit(next);
  };

  const doRandomize = () => {
    const next = { ...graphRef.current, nodes: randomize(graphRef.current) };
    setGraph(next); setDirty(true); fit(next);
    notify("Shuffled device positions", "info");
  };
  const resetStyle = () => { setControls(DEFAULT_CONTROLS); fit(graphRef.current); notify("Reset style and view", "info"); };

  const doSave = async () => {
    const submitted = stripLive(graphRef.current);
    const submittedKey = JSON.stringify(submitted);
    setBusy(true);
    try {
      const g = await saveTopology(submitted);
      if (JSON.stringify(stripLive(graphRef.current)) === submittedKey) {
        setGraph(g); setDirty(false); notify("Topology saved", "success");
      } else {
        setGraph((cur) => ({ ...cur, revision: g.revision }));
        notify("Topology saved; edits made during the save are still unsaved", "info");
      }
    } catch (e) { notify(e instanceof Error ? e.message : "Save failed", "error"); }
    finally { setBusy(false); }
  };
  const doAuto = async () => {
    const snapshot = stripLive(graphRef.current);
    setBusy(true);
    try {
      const g = await autoTopology(includeDiscovered);
      const built = JSON.stringify(stripLive(g));
      setGraph(g); setDirty(false); fit(g); setSel(null);
      notify(`Built a map from ${g.nodes.length} devices`, "success", {
        label: "Undo",
        onClick: () => { void undoMap(snapshot, built, "The map changed after auto-build, so nothing was restored"); },
      });
    } catch (e) { notify(e instanceof Error ? e.message : "Auto-build failed", "error"); }
    finally { setBusy(false); }
  };
  const doClear = async () => {
    const snapshot = stripLive(graphRef.current);
    setBusy(true);
    try {
      const g = await clearTopology();
      setGraph(g); setDirty(false); setSel(null); setConfirmClear(false);
      notify("Cleared the topology map", "info", {
        label: "Undo",
        onClick: () => { void undoMap(snapshot, null, "The map changed after the clear, so nothing was restored"); },
      });
    } catch (e) { notify(e instanceof Error ? e.message : "Clear failed", "error"); }
    finally { setBusy(false); }
  };
  // The whole map is one stored row, so undo means writing that snapshot back. It is
  // refused once anything new is on the canvas, otherwise the undo would erase it.
  const undoMap = async (snapshot: TopoGraph, built: string | null, staleMessage: string) => {
    const now = JSON.stringify(stripLive(graphRef.current));
    const untouched = built === null ? graphRef.current.nodes.length === 0 : now === built;
    if (!untouched) { notify(staleMessage, "error"); return; }
    setBusy(true);
    try {
      // The destructive action advanced the revision; undo must target that newer version.
      const g = await saveTopology({ ...snapshot, revision: graphRef.current.revision });
      setGraph(g); setDirty(false); fit(g); setSel(null);
      notify("Restored the map as it was", "success");
    } catch (e) { notify(e instanceof Error ? e.message : "Restore failed", "error"); }
    finally { setBusy(false); }
  };

  const exportSvg = () => { download("topology.svg", buildSvg(graph, controls, getComputedStyle(document.documentElement)), "image/svg+xml"); notify("Exported SVG", "success"); };
  const exportPng = async () => {
    try { await downloadPng(buildSvg(graph, controls, getComputedStyle(document.documentElement)), "topology.png", 2); notify("Exported PNG", "success"); }
    catch { notify("PNG export failed in this browser", "error"); }
  };
  const exportJson = () => { download("topology.json", JSON.stringify(stripLive(graph), null, 2), "application/json"); notify("Exported JSON", "success"); };

  const set = <K extends keyof TopoControls>(key: K, value: TopoControls[K]) => setControls((c) => ({ ...c, [key]: value }));

  if (!open) return null;

  const s = controls.nodeSize;
  const fromNode = linkFrom ? byId.get(linkFrom) : null;

  return (
    <div className={`topo workspace-topology${replaying ? " replaying" : ""}`} role="region" aria-label="Topology map">
      <div className="topo-bg" aria-hidden="true"><span className="tb b1" /><span className="tb b2" /><span className="tb b3" /></div>

      <header className="topo-top">
        <div className="topo-brand">
          <span className="topo-orb"><Icon name="share-2" size={20} strokeWidth={2} /></span>
          <div>
            <div className="topo-title">{replaying ? "Incident Replay" : "Topology map"}</div>
            <div className="topo-sub">{replaying ? "Recorded monitoring history" : "Drag devices · connect links · live health"}</div>
          </div>
        </div>
        <div className="topo-stats">
          <span className="ts"><Icon name="box" size={13} />{graph.nodes.length} devices</span>
          <span className="ts"><Icon name="git-branch" size={13} />{graph.links.length} links</span>
          <span className="ts up"><span className="ts-dot" style={{ background: STATUS_COLOR.up }} />{upCount} up</span>
          <span className="ts down"><span className="ts-dot" style={{ background: STATUS_COLOR.down }} />{downCount} down</span>
          {pausedCount > 0 && <span className="ts"><span className="ts-dot" style={{ background: STATUS_COLOR.paused }} />{pausedCount} paused</span>}
        </div>
        <div className="topo-spacer" />
        <div className="topo-zoom">
          <button className="icon-btn" onClick={() => zoomBy(1 / BUTTON_ZOOM_FACTOR)} aria-label="Zoom out"><Icon name="zoom-out" size={16} /></button>
          <span className="topo-zval mono">{Math.round(view.k * 100)}%</span>
          <button className="icon-btn" onClick={() => zoomBy(BUTTON_ZOOM_FACTOR)} aria-label="Zoom in"><Icon name="zoom-in" size={16} /></button>
          <span className="topo-fit-control">
            <button type="button" className="icon-btn" onClick={() => fit(graph)} aria-label="Fit to view" aria-describedby="topo-fit-help">
              <Icon name="crosshair" size={16} />
            </button>
            <span className="topo-fit-help" id="topo-fit-help" role="tooltip">Fit all devices on screen</span>
          </span>
        </div>
        {!replaying && <button className={`btn small ${dirty ? "success" : "ghost"}`} onClick={doSave} disabled={busy || !dirty}>
          <Icon name="save" size={15} />{dirty ? "Save changes" : "Saved"}
        </button>}
        <button className={`btn small ${replaying ? "" : "ghost"}`} onClick={toggleReplay} disabled={!loaded || busy}>
          <Icon name="clock" size={15} />{replaying ? "Back to live map" : "Incident Replay"}
        </button>
        <button className="btn small ghost topo-exit" onClick={onClose}><Icon name="x" size={15} />Dashboard</button>
      </header>

      {replaying && <ReplayTimeline playback={playback} onJump={jumpToEvent} />}
      <div className="topo-main">
        <div className="topo-canvas" ref={wrapRef}>
          <svg
            ref={svgRef}
            className={`topo-svg mode-${mode} ${linkFrom ? "linking" : ""}`}
            width="100%" height="100%"
            onPointerDown={onBgDown}
            onPointerMove={onMove}
            onPointerUp={endDrag}
            onPointerCancel={endDrag}
          >
            <defs>
              <pattern id="topo-grid" width={controls.gridSize} height={controls.gridSize} patternUnits="userSpaceOnUse">
                <path d={`M ${controls.gridSize} 0 L 0 0 0 ${controls.gridSize}`} fill="none" stroke="var(--stroke-2)" strokeWidth={1} />
              </pattern>
              <linearGradient id="topo-card" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--surface-raised)" /><stop offset="100%" stopColor="var(--surface)" />
              </linearGradient>
              <filter id="topo-soft" x="-70%" y="-70%" width="240%" height="240%">
                <feGaussianBlur stdDeviation="7" />
              </filter>
            </defs>

            <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
              {controls.showGrid && <rect x={-4000} y={-4000} width={8000} height={8000} fill="url(#topo-grid)" />}

              {graph.links.map((l) => {
                const a = byId.get(l.source), b = byId.get(l.target);
                if (!a || !b) return null;
                const geo = linkGeometry(a, b, controls.curve);
                const col = linkColor(l, [a, b], replaying ? "status" : controls.colorMode);
                const down = a.status === "down" || b.status === "down";
                const paused = a.status === "paused" || b.status === "paused";
                const isSel = sel?.kind === "link" && sel.id === l.id;
                const lbl = l.speed || l.label;
                return (
                  <g key={l.id} className={`topo-link ${isSel ? "sel" : ""}`}>
                    <path d={geo.d} fill="none" stroke={col} strokeWidth={controls.linkWidth} strokeOpacity={down ? 0.35 : 0.6} strokeLinecap="round" strokeDasharray={down ? "5 6" : undefined} />
                    {!replaying && controls.traffic && !down && !paused && (
                      <path className="topo-flow" d={geo.d} fill="none" stroke={col} strokeWidth={Math.max(2, controls.linkWidth)} strokeLinecap="round" strokeDasharray="2 12" />
                    )}
                    {isSel && <path d={geo.d} fill="none" stroke="var(--ink)" strokeWidth={controls.linkWidth + 3} strokeOpacity={0.25} strokeLinecap="round" />}
                    {!replaying && <path
                      className="topo-link-hit" d={geo.d} fill="none" stroke="transparent" strokeWidth={Math.max(16, controls.linkWidth + 12)}
                      onPointerDown={(e) => e.stopPropagation()}
                      onClick={(e) => { e.stopPropagation(); setSel({ kind: "link", id: l.id }); setAddOpen(false); }}
                    />}
                    {lbl && controls.showLabels && (
                      <text className="topo-link-label" x={geo.lx} y={geo.ly - 7} fill={col} fontSize={11} textAnchor="middle">{lbl}</text>
                    )}
                  </g>
                );
              })}

              {fromNode && cursor && (
                <path d={`M ${fromNode.x} ${fromNode.y} L ${cursor.x} ${cursor.y}`} fill="none" stroke={TYPE_COLOR[fromNode.type]} strokeWidth={2} strokeDasharray="4 6" strokeOpacity={0.8} strokeLinecap="round" />
              )}

              {nodes.map((n) => {
                const col = nodeColor(n, replaying ? "status" : controls.colorMode);
                const st = STATUS_COLOR[n.status || "unknown"];
                const downPorts = replaying ? frame.get(bindings.get(n.id) ?? "")?.ports.filter(port => port.status === "down") : undefined;
                const isSel = sel?.kind === "node" && sel.id === n.id;
                const isFrom = linkFrom === n.id;
                const inService = selectedDependencies.has(bindings.get(n.id) ?? "");
                const labelY = 30 * s + 15;
                return (
                  <g key={n.id} className={`topo-node ${isSel ? "sel" : ""} ${isFrom ? "from" : ""} ${inService ? "service-dependency" : ""} st-${n.status || "unknown"}`} transform={`translate(${n.x} ${n.y})`} onPointerDown={(e) => onNodeDown(e, n)}>
                    <g transform={`scale(${s})`}>
                      {inService && <rect x={-38} y={-38} width={76} height={76} rx={22} fill="none"
                        stroke="var(--cyan)" strokeWidth={3} strokeDasharray="5 4" />}
                      {controls.glow > 0 && <circle r={38} fill={col} opacity={0.5 * controls.glow} filter="url(#topo-soft)" />}
                      {(isSel || isFrom) && <rect className="topo-ring" x={-33} y={-33} width={66} height={66} rx={19} fill="none" stroke={isFrom ? TYPE_COLOR[n.type] : col} strokeWidth={2} />}
                      <rect x={-28} y={-28} width={56} height={56} rx={16} fill="url(#topo-card)" stroke={col} strokeWidth={2} />
                      <g transform="translate(-13 -13)" style={{ color: col }}>
                        <Icon name={NODE_ICON[n.type]} size={26} strokeWidth={1.8} />
                      </g>
                      <circle cx={20} cy={-20} r={6} fill={st} stroke="var(--bg-0)" strokeWidth={2} />
                      {!replaying && n.status === "up" && <circle className="topo-pulse" cx={20} cy={-20} r={6} fill="none" stroke={st} strokeWidth={2} />}
                      {!!downPorts?.length && <g className="replay-port-badge" transform="translate(-22 -22)">
                        <title>{downPorts.map(port => `${port.role} · ${port.key} down`).join(", ")}</title>
                        <circle r={10} fill={STATUS_COLOR.down} stroke="var(--surface)" strokeWidth={2} />
                        <text textAnchor="middle" dominantBaseline="central" fill="#fff" fontSize={10} fontWeight={700}>{downPorts.length}</text>
                      </g>}
                    </g>
                    {controls.showLabels && (
                      <>
                        <text className="topo-label" x={0} y={labelY} fill="var(--ink)" fontSize={controls.labelSize} fontWeight={600} textAnchor="middle">{n.label}</text>
                        {n.address && <text className="topo-addr" x={0} y={labelY + 15} fill="var(--muted)" fontSize={11} textAnchor="middle">{n.address}</text>}
                      </>
                    )}
                  </g>
                );
              })}
            </g>
          </svg>

          {!replaying && <div className="topo-tools">
            <div className="topo-seg">
              <button className={mode === "select" ? "on" : ""} onClick={() => { setMode("select"); setLinkFrom(null); }} title="Select & drag"><Icon name="move" size={15} />Select</button>
              <button className={mode === "connect" ? "on" : ""} onClick={() => { setMode("connect"); setSel(null); }} title="Connect two devices"><Icon name="link" size={15} />Connect</button>
            </div>
            <div className="topo-add-wrap">
              <button className={`btn small ${addOpen ? "" : "ghost"}`} onClick={() => setAddOpen((v) => !v)}><Icon name="plus" size={15} />Device</button>
              {addOpen && (
                <div className="topo-add-pop">
                  <div className="tap-title">Add a device</div>
                  <label className="tap-label">From a monitored target</label>
                  <div className="select-wrap">
                    <select value={addTarget} onChange={(e) => setAddTarget(e.target.value)} aria-label="Add from target">
                      <option value="">Blank device…</option>
                      {targets.map((t) => <option key={t.name} value={t.name}>{t.name} · {t.type}</option>)}
                    </select>
                    <span className="chev"><Icon name="chevron-down" size={16} /></span>
                  </div>
                  {!addTarget && (
                    <>
                      <label className="tap-label">Device type</label>
                      <div className="select-wrap">
                        <select value={addType} onChange={(e) => setAddType(e.target.value as TopoNodeType)} aria-label="Device type">
                          {NODE_TYPES.map((t) => <option key={t} value={t}>{NODE_LABEL[t]}</option>)}
                        </select>
                        <span className="chev"><Icon name="chevron-down" size={16} /></span>
                      </div>
                    </>
                  )}
                  <button className="btn small success tap-add" onClick={addDevice}><Icon name="plus" size={14} />Add to map</button>
                </div>
              )}
            </div>
          </div>}

          {mode === "connect" && (
            <div className="topo-hint linking"><Icon name="link" size={14} />{linkFrom ? "Now click the destination device" : "Click a source device to start a link"}</div>
          )}
          {!replaying && mode === "select" && graph.nodes.length > 0 && (
            <div className="topo-hint"><Icon name="move" size={14} />Drag devices to arrange · scroll to zoom · drag the background to pan</div>
          )}

          {loaded && graph.nodes.length === 0 && (
            <div className="topo-empty">
              <span className="te-ico"><Icon name="share-2" size={26} /></span>
              <h3>Your map is empty</h3>
              <p>{replaying ? "Incident events are available in the event list." : "Auto-build a starter topology from your monitored targets, then drag and connect to match your network."}</p>
              {!replaying && <button className="btn" onClick={doAuto} disabled={busy}><Icon name="zap" size={16} />Build from {targets.length} target{targets.length === 1 ? "" : "s"}</button>}
            </div>
          )}
        </div>

        {replaying ? <ReplayEvents data={playback.data} at={playback.at} mappedTargets={mappedTargets} onJump={jumpToEvent}
          impact={playback.data && <ReplayServiceImpact services={services} states={serviceStates} selected={selectedService} onSelect={selectService} />}
          selected={selNode ? { label: selNode.label, reading: frame.get(bindings.get(selNode.id) ?? "") } : null} /> :
        <aside className="topo-side">
          <ServiceImpact services={services} states={serviceStates} targets={targets} selected={selectedService}
            onSelect={selectService} onChange={setServices} error={serviceError} onRetry={() => setServiceReload(value => value + 1)} />
          <section className="ts-sec">
            <div className="ts-head"><Icon name="layers" size={15} />Layout</div>
            <div className="ts-layouts">
              {(["radial", "tiered", "grid", "force"] as LayoutKind[]).map((k) => (
                <button key={k} className={`ts-layout ${controls.layout === k ? "on" : ""}`} onClick={() => applyLayout(k)}>
                  <Icon name={k === "radial" ? "crosshair" : k === "tiered" ? "layers" : k === "grid" ? "grid" : "shuffle"} size={16} />
                  <span>{k[0].toUpperCase() + k.slice(1)}</span>
                </button>
              ))}
            </div>
            <div className="ts-btn-row">
              <button className="btn small ghost" onClick={() => fit(graph)}><Icon name="crosshair" size={14} />Fit</button>
              <button className="btn small ghost" onClick={doRandomize}><Icon name="shuffle" size={14} />Shuffle</button>
              <button className="btn small ghost" onClick={resetStyle}><Icon name="undo" size={14} />Reset</button>
            </div>
          </section>

          <section className="ts-sec">
            <div className="ts-head"><Icon name="sliders" size={15} />Style</div>
            <Slider label="Node size" value={controls.nodeSize} min={0.6} max={1.8} step={0.05} fmt={(v) => `${v.toFixed(2)}×`} onChange={(v) => set("nodeSize", v)} />
            <Slider label="Link width" value={controls.linkWidth} min={1} max={6} step={0.2} fmt={(v) => `${v.toFixed(1)}px`} onChange={(v) => set("linkWidth", v)} />
            <Slider label="Link curve" value={controls.curve} min={0} max={1} step={0.05} fmt={(v) => v.toFixed(2)} onChange={(v) => set("curve", v)} />
            <Slider label="Glow" value={controls.glow} min={0} max={1} step={0.05} fmt={(v) => `${Math.round(v * 100)}%`} onChange={(v) => set("glow", v)} />
            <Slider label="Label size" value={controls.labelSize} min={9} max={20} step={1} fmt={(v) => `${v}px`} onChange={(v) => set("labelSize", v)} />
            <Slider label="Grid size" value={controls.gridSize} min={24} max={96} step={4} fmt={(v) => `${v}px`} onChange={(v) => set("gridSize", v)} disabled={!controls.showGrid} />
            <div className="ts-toggles">
              <Toggle label="Labels" icon="eye" on={controls.showLabels} onClick={() => set("showLabels", !controls.showLabels)} />
              <Toggle label="Grid" icon="grid" on={controls.showGrid} onClick={() => set("showGrid", !controls.showGrid)} />
              <Toggle label="Traffic" icon="activity" on={controls.traffic} onClick={() => set("traffic", !controls.traffic)} />
            </div>
            <div className="ts-color">
              <span className="ts-color-label">Color by</span>
              <div className="topo-seg small">
                <button className={controls.colorMode === "type" ? "on" : ""} onClick={() => set("colorMode", "type" as ColorMode)}>Device type</button>
                <button className={controls.colorMode === "status" ? "on" : ""} onClick={() => set("colorMode", "status" as ColorMode)}>Live status</button>
              </div>
            </div>
          </section>

          <section className="ts-sec">
            <div className="ts-head"><Icon name="zap" size={15} />Build</div>
            <label className="ts-check">
              <input type="checkbox" checked={includeDiscovered} onChange={(e) => setIncludeDiscovered(e.target.checked)} />
              Include discovered hosts
            </label>
            <div className="ts-btn-row">
              <button className="btn small" onClick={doAuto} disabled={busy}><Icon name="zap" size={14} />Auto-build</button>
              {confirmClear
                ? <button className="btn small danger" onClick={doClear} disabled={busy}><Icon name="trash" size={14} />Confirm clear</button>
                : <button className="btn small ghost" onClick={() => setConfirmClear(true)} disabled={busy || graph.nodes.length === 0}><Icon name="trash" size={14} />Clear map</button>}
            </div>
            {confirmClear && graph.nodes.some((node) => Object.keys(node.inventory ?? {}).length > 0) && (
              <p className="ts-insp-empty">Clearing the map also removes its device inventory.</p>
            )}
          </section>

          <section className="ts-sec">
            <div className="ts-head"><Icon name="download" size={15} />Export</div>
            <div className="ts-btn-row">
              <button className="btn small ghost" onClick={exportSvg} disabled={!graph.nodes.length}><Icon name="image" size={14} />SVG</button>
              <button className="btn small ghost" onClick={exportPng} disabled={!graph.nodes.length}><Icon name="image" size={14} />PNG</button>
              <button className="btn small ghost" onClick={exportJson} disabled={!graph.nodes.length}><Icon name="braces" size={14} />JSON</button>
            </div>
            <HandoverReport dirty={dirty} notify={notify}
              sites={[...new Set(graph.nodes.flatMap((node) => node.inventory?.site || []))].sort()} />
          </section>

          <DeviceInventoryPanel graph={graph} selected={selNode} busy={busy}
            onSelect={(id) => setSel({ kind: "node", id })}
            onEdit={(id, inventory) => patchNode(id, { inventory })}
            onExport={() => {
              const topology = stripLive(graph);
              const inventory = topology.nodes.map((node) => ({
                id: node.id, name: node.label, type: node.type, address: node.address,
                monitored_target: node.target, ...node.inventory,
              }));
              download("topology-inventory.json", JSON.stringify({ inventory, topology }, null, 2), "application/json");
              notify("Exported topology and inventory", "success");
            }} />

          <TopologyBaselines canSave={loaded && !!graph.nodes.length} dirty={dirty} busy={busy} notify={notify} />
          <SwitchPortInventory notify={notify} />

          <section className="ts-sec ts-inspector">
            <div className="ts-head"><Icon name="pencil" size={15} />Inspector</div>
            {selNode ? (
              <div className="ts-insp">
                <div className="ts-insp-top">
                  <span className="ts-insp-ico" style={{ color: TYPE_COLOR[selNode.type], borderColor: TYPE_COLOR[selNode.type] }}><Icon name={NODE_ICON[selNode.type]} size={18} /></span>
                  <span className={`badge ${selNode.status || "unknown"}`}><span className="bdot" />{selNode.status || "unknown"}</span>
                  {selNode.latency_ms != null && <span className="ts-lat mono">{selNode.latency_ms.toFixed(1)} ms</span>}
                </div>
                <div className="field"><label>Label</label><input className="input" value={selNode.label} onChange={(e) => patchNode(selNode.id, { label: e.target.value })} /></div>
                <div className="field"><label>Device type</label>
                  <select className="select" value={selNode.type} onChange={(e) => patchNode(selNode.id, { type: e.target.value as TopoNodeType })}>
                    {NODE_TYPES.map((t) => <option key={t} value={t}>{NODE_LABEL[t]}</option>)}
                  </select>
                </div>
                <div className="field"><label>Address</label><input className="input mono" value={selNode.address || ""} onChange={(e) => patchNode(selNode.id, { address: e.target.value })} placeholder="10.0.0.1" /></div>
                <div className="field"><label>Bind to monitored target</label>
                  <select className="select" value={selNode.target || ""} onChange={(e) => {
                    const name = e.target.value;
                    const t = targets.find((x) => x.name === name);
                    patchNode(selNode.id, t ? { target: name, address: t.address, type: TARGET_DEVICE[t.type] ?? "generic" } : { target: null });
                  }}>
                    <option value="">Not bound (static)</option>
                    {targets.map((t) => <option key={t.name} value={t.name}>{t.name}</option>)}
                  </select>
                </div>
                {nodeMeta.length > 0 && (
                  <dl className="ts-meta">
                    {nodeMeta.map(([k, v]) => (
                      <div key={k}><dt>{k}</dt><dd title={v}>{v}</dd></div>
                    ))}
                  </dl>
                )}
                <button className="btn small danger ts-del" onClick={removeSelected}><Icon name="trash" size={14} />Delete device</button>
              </div>
            ) : selLink ? (
              <div className="ts-insp">
                <div className="ts-insp-top">
                  <span className="ts-insp-ico" style={{ color: LINK_COLOR[selLink.kind], borderColor: LINK_COLOR[selLink.kind] }}><Icon name="git-branch" size={18} /></span>
                  <span className="ts-link-ends">{byId.get(selLink.source)?.label ?? "?"} → {byId.get(selLink.target)?.label ?? "?"}</span>
                </div>
                <div className="field"><label>Link type</label>
                  <select className="select" value={selLink.kind} onChange={(e) => patchLink(selLink.id, { kind: e.target.value as TopoLinkKind })}>
                    {LINK_KINDS.map((k) => <option key={k} value={k}>{LINK_LABEL[k]}</option>)}
                  </select>
                </div>
                <div className="field"><label>Speed / capacity</label><input className="input" value={selLink.speed || ""} onChange={(e) => patchLink(selLink.id, { speed: e.target.value })} placeholder="1G" /></div>
                <div className="field"><label>Label</label><input className="input" value={selLink.label || ""} onChange={(e) => patchLink(selLink.id, { label: e.target.value })} placeholder="uplink" /></div>
                <button className="btn small danger ts-del" onClick={removeSelected}><Icon name="trash" size={14} />Delete link</button>
              </div>
            ) : (
              <p className="ts-insp-empty"><Icon name="info" size={15} />Select a device or link on the map to edit it. Use <strong>Connect</strong> to draw a new link.</p>
            )}
          </section>

          <section className="ts-sec ts-legend">
            <div className="ts-head"><Icon name="info" size={15} />Legend</div>
            <div className="ts-legend-grid">
              {NODE_TYPES.map((t) => (
                <span key={t} className="ts-leg"><span className="ts-leg-sw" style={{ background: TYPE_COLOR[t] }} /><Icon name={NODE_ICON[t]} size={13} />{NODE_LABEL[t]}</span>
              ))}
            </div>
            <div className="ts-legend-links">
              {LINK_KINDS.map((k) => <span key={k} className="ts-leg"><span className="ts-leg-line" style={{ background: LINK_COLOR[k] }} />{LINK_LABEL[k]}</span>)}
            </div>
          </section>
        </aside>}
      </div>
    </div>
  );
}

function Slider({
  label, value, min, max, step, fmt, onChange, disabled,
}: { label: string; value: number; min: number; max: number; step: number; fmt: (v: number) => string; onChange: (v: number) => void; disabled?: boolean }) {
  return (
    <div className={`ts-slider ${disabled ? "disabled" : ""}`}>
      <div className="ts-slider-top"><span>{label}</span><span className="mono">{fmt(value)}</span></div>
      <input type="range" min={min} max={max} step={step} value={value} disabled={disabled}
        onChange={(e) => onChange(Number(e.target.value))} aria-label={label} />
    </div>
  );
}

function Toggle({ label, icon, on, onClick }: { label: string; icon: "eye" | "grid" | "activity"; on: boolean; onClick: () => void }) {
  return (
    <button className={`ts-toggle ${on ? "on" : ""}`} onClick={onClick} aria-pressed={on}>
      <Icon name={icon} size={14} />{label}
    </button>
  );
}
