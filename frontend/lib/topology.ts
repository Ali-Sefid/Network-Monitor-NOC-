import type { IconName } from "@/components/Icon";
import type { TopoGraph, TopoLink, TopoLinkKind, TopoNode, TopoNodeType } from "@/lib/api";

export type LayoutKind = "radial" | "tiered" | "grid" | "force";
export type ColorMode = "type" | "status";

export interface TopoControls {
  layout: LayoutKind;
  nodeSize: number;
  linkWidth: number;
  curve: number;
  glow: number;
  labelSize: number;
  showLabels: boolean;
  showGrid: boolean;
  gridSize: number;
  traffic: boolean;
  colorMode: ColorMode;
}

export const DEFAULT_CONTROLS: TopoControls = {
  layout: "radial", nodeSize: 1, linkWidth: 2.4, curve: 0.35, glow: 0.55,
  labelSize: 13, showLabels: true, showGrid: true, gridSize: 48, traffic: true, colorMode: "type",
};

export const NODE_ICON: Record<TopoNodeType, IconName> = {
  router: "router", switch: "switch", firewall: "shield", server: "server", cloud: "cloud",
  ap: "wifi", host: "cpu", service: "zap", generic: "box",
};

export const NODE_LABEL: Record<TopoNodeType, string> = {
  router: "Router", switch: "Switch", firewall: "Firewall", server: "Server", cloud: "Cloud / WAN",
  ap: "Access point", host: "Host", service: "Service", generic: "Device",
};

export const TYPE_COLOR: Record<TopoNodeType, string> = {
  router: "var(--cyan, #22d3ee)", switch: "var(--indigo, #6366f1)", firewall: "var(--rose, #fb7185)", server: "var(--amber, #fbbf24)", cloud: "var(--blue, #60a5fa)",
  ap: "var(--violet, #a78bfa)", host: "var(--green, #34d399)", service: "var(--magenta, #e879f9)", generic: "var(--muted, #97a3c7)",
};

export const STATUS_COLOR: Record<string, string> = { up: "var(--green, #34d399)", down: "var(--red, #f43f5e)", paused: "var(--amber, #fbbf24)", unknown: "var(--faint, #5d6a8c)" };
export const LINK_COLOR: Record<TopoLinkKind, string> = {
  ethernet: "var(--cyan, #22d3ee)", fiber: "var(--violet, #a78bfa)", wireless: "var(--green, #34d399)", logical: "var(--amber, #fbbf24)",
};
export const LINK_LABEL: Record<TopoLinkKind, string> = {
  ethernet: "Ethernet", fiber: "Fiber", wireless: "Wireless", logical: "Logical",
};

export const NODE_TYPES = Object.keys(NODE_ICON) as TopoNodeType[];
export const LINK_KINDS = Object.keys(LINK_COLOR) as TopoLinkKind[];

const round = (n: number) => Math.round(n * 10) / 10;
export const clamp = (n: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, n));

export function nodeColor(n: TopoNode, mode: ColorMode): string {
  return mode === "status" ? (STATUS_COLOR[n.status || "unknown"] || STATUS_COLOR.unknown) : TYPE_COLOR[n.type];
}
export function linkColor(l: TopoLink, nodes: TopoNode[], mode: ColorMode): string {
  if (mode === "status") {
    const s = nodes.find((n) => n.id === l.source);
    const t = nodes.find((n) => n.id === l.target);
    if (s?.status === "down" || t?.status === "down") return STATUS_COLOR.down;
    if (s?.status === "paused" || t?.status === "paused") return STATUS_COLOR.paused;
    return s?.status === "up" && t?.status === "up" ? STATUS_COLOR.up : STATUS_COLOR.unknown;
  }
  return LINK_COLOR[l.kind];
}

export function linkGeometry(a: TopoNode, b: TopoNode, curve: number) {
  const dx = b.x - a.x, dy = b.y - a.y;
  const dist = Math.hypot(dx, dy) || 1;
  const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
  const off = curve * dist * 0.2;
  const cx = mx + (-dy / dist) * off, cy = my + (dx / dist) * off;
  return {
    d: `M ${a.x} ${a.y} Q ${cx} ${cy} ${b.x} ${b.y}`,
    lx: 0.25 * a.x + 0.5 * cx + 0.25 * b.x,
    ly: 0.25 * a.y + 0.5 * cy + 0.25 * b.y,
  };
}

// --- layouts (pure: return nodes with new x/y) ---

export function computeLayout(kind: LayoutKind, graph: TopoGraph): TopoNode[] {
  const nodes = graph.nodes;
  const n = nodes.length;
  if (!n) return nodes;
  if (kind === "grid") {
    const cols = Math.ceil(Math.sqrt(n));
    const rows = Math.ceil(n / cols);
    const gap = 200;
    return nodes.map((nd, i) => {
      const c = i % cols, r = Math.floor(i / cols);
      return { ...nd, x: round((c - (cols - 1) / 2) * gap), y: round((r - (rows - 1) / 2) * gap) };
    });
  }
  if (kind === "tiered") {
    const tier: Record<TopoNodeType, number> = {
      cloud: 0, router: 1, firewall: 1, switch: 2, ap: 2, server: 3, host: 3, service: 4, generic: 4,
    };
    const groups = new Map<number, TopoNode[]>();
    nodes.forEach((nd) => { const t = tier[nd.type]; groups.set(t, [...(groups.get(t) || []), nd]); });
    const tiers = [...groups.keys()].sort((a, b) => a - b);
    const out: TopoNode[] = [];
    tiers.forEach((t, ti) => {
      const g = groups.get(t) || [];
      const gap = 200;
      g.forEach((nd, i) => out.push({ ...nd, x: round((i - (g.length - 1) / 2) * gap), y: round((ti - (tiers.length - 1) / 2) * 180) }));
    });
    return nodes.map((nd) => out.find((o) => o.id === nd.id) || nd);
  }
  if (kind === "force") return forceLayout(nodes, graph.links);
  // radial
  const r = Math.max(220, n * 26);
  return nodes.map((nd, i) => {
    const ang = (i / n) * Math.PI * 2 - Math.PI / 2;
    return { ...nd, x: round(Math.cos(ang) * r), y: round(Math.sin(ang) * r) };
  });
}

function forceLayout(nodes: TopoNode[], links: TopoLink[], iterations = 200): TopoNode[] {
  const n = nodes.length;
  const k = Math.sqrt((640 * 640) / n);
  const idx = new Map(nodes.map((nd, i) => [nd.id, i]));
  const pos = nodes.map((nd, i) => ({
    x: nd.x || Math.cos((i / n) * Math.PI * 2) * 260,
    y: nd.y || Math.sin((i / n) * Math.PI * 2) * 260,
  }));
  const edges = links
    .map((l) => [idx.get(l.source), idx.get(l.target)] as [number | undefined, number | undefined])
    .filter((e): e is [number, number] => e[0] != null && e[1] != null);
  let temp = 140;
  for (let it = 0; it < iterations; it++) {
    const disp = pos.map(() => ({ x: 0, y: 0 }));
    for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) {
      const dx = pos[i].x - pos[j].x, dy = pos[i].y - pos[j].y;
      const d = Math.hypot(dx, dy) || 0.01;
      const rep = (k * k) / d, ux = dx / d, uy = dy / d;
      disp[i].x += ux * rep; disp[i].y += uy * rep;
      disp[j].x -= ux * rep; disp[j].y -= uy * rep;
    }
    for (const [a, b] of edges) {
      const dx = pos[a].x - pos[b].x, dy = pos[a].y - pos[b].y;
      const d = Math.hypot(dx, dy) || 0.01;
      const att = (d * d) / k, ux = dx / d, uy = dy / d;
      disp[a].x -= ux * att; disp[a].y -= uy * att;
      disp[b].x += ux * att; disp[b].y += uy * att;
    }
    for (let i = 0; i < n; i++) {
      disp[i].x -= pos[i].x * 0.025; disp[i].y -= pos[i].y * 0.025;
      const d = Math.hypot(disp[i].x, disp[i].y) || 0.01;
      pos[i].x += (disp[i].x / d) * Math.min(d, temp);
      pos[i].y += (disp[i].y / d) * Math.min(d, temp);
    }
    temp *= 0.97;
  }
  const cx = pos.reduce((s, p) => s + p.x, 0) / n, cy = pos.reduce((s, p) => s + p.y, 0) / n;
  return nodes.map((nd, i) => ({ ...nd, x: round(pos[i].x - cx), y: round(pos[i].y - cy) }));
}

export function randomize(graph: TopoGraph): TopoNode[] {
  return graph.nodes.map((nd) => ({ ...nd, x: round((Math.random() * 2 - 1) * 460), y: round((Math.random() * 2 - 1) * 360) }));
}

export interface View { x: number; y: number; k: number }

export function fitView(nodes: TopoNode[], vw: number, vh: number, pad = 110): View {
  if (!nodes.length) return { x: vw / 2, y: vh / 2, k: 1 };
  const xs = nodes.map((n) => n.x), ys = nodes.map((n) => n.y);
  const minX = Math.min(...xs), maxX = Math.max(...xs);
  const minY = Math.min(...ys), maxY = Math.max(...ys);
  const w = maxX - minX + pad * 2, h = maxY - minY + pad * 2;
  const k = clamp(Math.min(vw / w, vh / h), 0.2, 1.6);
  const cx = (minX + maxX) / 2, cy = (minY + maxY) / 2;
  return { x: vw / 2 - cx * k, y: vh / 2 - cy * k, k };
}

// --- standalone SVG export (inline styles, no external CSS) ---

function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function buildSvg(graph: TopoGraph, c: TopoControls, palette?: CSSStyleDeclaration): string {
  const nodes = graph.nodes;
  const pad = 120;
  const xs = nodes.map((n) => n.x), ys = nodes.map((n) => n.y);
  const minX = (nodes.length ? Math.min(...xs) : -300) - pad;
  const minY = (nodes.length ? Math.min(...ys) : -220) - pad;
  const maxX = (nodes.length ? Math.max(...xs) : 300) + pad;
  const maxY = (nodes.length ? Math.max(...ys) : 220) + pad;
  const w = Math.max(640, maxX - minX), h = Math.max(480, maxY - minY);
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const parts: string[] = [];
  parts.push(`<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="${minX} ${minY} ${w} ${h}" font-family="Segoe UI, system-ui, sans-serif">`);
  parts.push(`<rect x="${minX}" y="${minY}" width="${w}" height="${h}" fill="var(--bg-0, #04060f)"/>`);
  if (c.showGrid) {
    parts.push(`<defs><pattern id="g" width="${c.gridSize}" height="${c.gridSize}" patternUnits="userSpaceOnUse"><path d="M ${c.gridSize} 0 L 0 0 0 ${c.gridSize}" fill="none" stroke="var(--stroke-2, rgba(255,255,255,0.05))" stroke-width="1"/></pattern></defs>`);
    parts.push(`<rect x="${minX}" y="${minY}" width="${w}" height="${h}" fill="url(#g)"/>`);
  }
  for (const l of graph.links) {
    const a = byId.get(l.source), b = byId.get(l.target);
    if (!a || !b) continue;
    const geo = linkGeometry(a, b, c.curve);
    const col = linkColor(l, nodes, c.colorMode);
    parts.push(`<path d="${geo.d}" fill="none" stroke="${col}" stroke-width="${c.linkWidth}" stroke-opacity="0.75" stroke-linecap="round"/>`);
    const lbl = l.speed || l.label;
    if (lbl) parts.push(`<text x="${geo.lx}" y="${geo.ly - 6}" fill="${col}" font-size="11" text-anchor="middle">${esc(lbl)}</text>`);
  }
  const s = c.nodeSize;
  for (const n of nodes) {
    const col = nodeColor(n, c.colorMode);
    const st = STATUS_COLOR[n.status || "unknown"];
    parts.push(`<g transform="translate(${n.x} ${n.y}) scale(${s})">`);
    if (c.glow > 0) parts.push(`<circle r="40" fill="${col}" opacity="${0.18 * c.glow}"/>`);
    parts.push(`<rect x="-28" y="-28" width="56" height="56" rx="16" fill="var(--surface, #0b1120)" stroke="${col}" stroke-width="2"/>`);
    parts.push(`<text x="0" y="5" fill="${col}" font-size="15" font-weight="700" text-anchor="middle">${esc(NODE_LABEL[n.type].slice(0, 2).toUpperCase())}</text>`);
    parts.push(`<circle cx="21" cy="-21" r="6" fill="${st}" stroke="var(--bg-0, #04060f)" stroke-width="2"/>`);
    if (c.showLabels) {
      parts.push(`<text x="0" y="${44 / s}" fill="var(--ink, #eef2ff)" font-size="${c.labelSize / s}" font-weight="600" text-anchor="middle">${esc(n.label)}</text>`);
      if (n.address) parts.push(`<text x="0" y="${60 / s}" fill="var(--muted, #97a3c7)" font-size="${11 / s}" text-anchor="middle">${esc(n.address)}</text>`);
    }
    parts.push(`</g>`);
  }
  parts.push(`</svg>`);
  const svg = parts.join("\n");
  // An exported SVG has its own document. Resolve theme colors before saving it.
  return svg.replace(/var\((--[a-z0-9-]+), (#[a-f0-9]+|rgba\([^)]+\))\)/g,
    (_, token: string, fallback: string) => esc(palette?.getPropertyValue(token).trim() || fallback));
}

// a.click() only *starts* the download; revoking the blob URL synchronously can
// cancel it in some browsers. Keep it alive until the save is well under way.
function saveUrl(url: string, filename: string) {
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 40_000);
}

export function download(filename: string, content: string, mime: string) {
  saveUrl(URL.createObjectURL(new Blob([content], { type: mime })), filename);
}

export function downloadPng(svg: string, filename: string, scale = 2): Promise<void> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const url = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = img.width * scale; canvas.height = img.height * scale;
      const ctx = canvas.getContext("2d");
      if (!ctx) { reject(new Error("no canvas")); return; }
      ctx.scale(scale, scale);
      ctx.drawImage(img, 0, 0);
      canvas.toBlob((blob) => {
        if (!blob) { reject(new Error("encode failed")); return; }
        const u = URL.createObjectURL(blob);
        saveUrl(u, filename);
        resolve();
      }, "image/png");
    };
    img.onerror = () => reject(new Error("SVG rasterize failed"));
    img.src = url;
  });
}
