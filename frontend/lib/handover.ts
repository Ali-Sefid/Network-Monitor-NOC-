import type { Alert, TopoGraph, TopologyChange, TopologyComparison } from "@/lib/api";
import { buildSvg, DEFAULT_CONTROLS } from "@/lib/topology";

const encode = (value: unknown) => String(value ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c);

function table(headers: string[], rows: unknown[][], empty: string) {
  if (!rows.length) return `<p>${encode(empty)}</p>`;
  return `<table><thead><tr>${headers.map((header) => `<th scope="col">${encode(header)}</th>`).join("")}</tr></thead><tbody>
    ${rows.map((row) => `<tr>${row.map((cell) => `<td>${encode(cell == null || cell === "" ? "—" : cell)}</td>`).join("")}</tr>`).join("")}
    </tbody></table>`;
}

function changeLabel(change: TopologyChange) {
  const row = change.after ?? change.before;
  return change.kind === "device" ? row?.label : `${row?.source_label} → ${row?.target_label}`;
}

const fmtDate = (ts: number) => new Date(ts * 1000).toLocaleString();

export function handoverHtml(graph: TopoGraph, alerts: Alert[], baseline: TopologyComparison | null, site?: string) {
  const nodes = graph.nodes.filter((node) => !site || node.inventory?.site === site);
  const names = new Map(nodes.map((node) => [node.id, node.label]));
  const links = graph.links.filter((link) => names.has(link.source) && names.has(link.target));
  const targets = new Set(nodes.map((node) => node.target).filter(Boolean));
  const listedAlerts = alerts.filter((alert) => !site || targets.has(alert.target));
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>${encode(site || "Network")} handover</title>
<style>
  body{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;padding:0 1rem;max-width:75rem;color:#172234}
  h1,h2{line-height:1.15} h2{margin:2rem 0 .75rem} p{margin:.5rem 0}
  svg{display:block;max-width:100%;height:auto;break-inside:avoid}
  .table-wrap{overflow-x:auto} table{border-collapse:collapse;width:100%;text-align:left}
  th,td{border-bottom:1px solid #c6d1df;vertical-align:top;padding:.45rem;overflow-wrap:anywhere;white-space:pre-wrap}
  th{background:#eef3f8} tr{break-inside:avoid}
  @media print{body{font-size:9pt;margin:0;padding:0} h2{break-after:avoid} .table-wrap{overflow:visible} svg{max-height:15cm}}
</style></head><body>
<h1>${encode(site || "Network")} handover</h1>
<p>Generated ${encode(new Date().toLocaleString())} · ${nodes.length} devices · ${links.length} links</p>
<h2>Topology</h2>
${nodes.length ? buildSvg({ nodes, links }, { ...DEFAULT_CONTROLS, showGrid: false, showLabels: true }) : "<p>No devices in scope.</p>"}
<div class="table-wrap">${table(["From", "To", "Type", "Label", "Speed"], links.map((link) =>
    [names.get(link.source), names.get(link.target), link.kind, link.label, link.speed]), "No links in scope.")}</div>
<h2>Device inventory</h2>
<div class="table-wrap">${table(["Device", "Address", "Type", "Site", "VLAN", "Role", "Owner", "Serial number", "Notes"], nodes.map((node) =>
    [node.label, node.address, node.type, node.inventory?.site, node.inventory?.vlan, node.inventory?.role,
      node.inventory?.owner, node.inventory?.serial_number, node.inventory?.notes]), "No devices in scope.")}</div>
<h2>Active and recent alerts</h2>
<div class="table-wrap">${table(["Time", "Target", "Alert", "Status", "Acknowledged by"], listedAlerts.map((alert) =>
    [fmtDate(alert.ts), alert.target, alert.message, `${alert.active ? "Active" : "Resolved"}${alert.notification_muted ? " · muted" : ""}`,
      alert.acknowledged_by]), "No alerts in scope.")}</div>
<h2>Changes since baseline</h2>
${baseline ? `<p>${encode(baseline.baseline.name)} · ${encode(fmtDate(baseline.baseline.created_at))}</p>
<div class="table-wrap">${table(["Change", "Item", "Updated fields"], baseline.changes.map((change) =>
    [`${change.kind} ${change.action}`, changeLabel(change), change.fields.join(", ")]), "No changes in scope.")}</div>`
    : "<p>No baseline selected.</p>"}
</body></html>`;
}
