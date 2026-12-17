"use client";

import { useEffect, useState } from "react";
import { fetchTopology, type Alert, type InventoryField, type SnmpExtra, type Target, type TopoNode } from "@/lib/api";

const inventoryLabels: Record<InventoryField, string> = {
  site: "Site", vlan: "VLAN", role: "Role", owner: "Owner", serial_number: "Serial number", notes: "Notes",
};

export default function TargetDetailsSummary({ target, alerts }: { target: Target; alerts: Alert[] }) {
  const [inventory, setInventory] = useState<TopoNode["inventory"]>();
  useEffect(() => {
    let current = true;
    fetchTopology().then(graph => {
      if (current) setInventory(graph.nodes.find(node => node.target === target.name)?.inventory);
    }).catch(() => { /* An offline topology does not hide live monitoring facts. */ });
    return () => { current = false; };
  }, [target.name]);

  const sample = target.latest;
  const status = target.paused ? "Paused" : !sample ? "Awaiting first check" : sample.up ? "Up" : "Down";
  const snmp = target.type === "snmp" ? sample?.extra as SnmpExtra | undefined : undefined;
  const targetAlerts = alerts.filter(alert => alert.target === target.name);
  const fields: [string, string | number | undefined][] = [
    ["Status", status], ["Address", target.address || "This machine"], ["Monitor", target.type],
    ["Last check", sample ? new Date(sample.ts * 1000).toLocaleString() : undefined],
    ["Latency", sample?.latency_ms != null ? `${sample.latency_ms} ms` : undefined],
    ["HTTP status", sample?.status_code ?? undefined],
    ["CPU", sample?.cpu != null ? `${sample.cpu}%` : undefined],
    ["Memory", sample?.mem != null ? `${sample.mem}%` : undefined],
    ["SNMP system name", snmp?.sys_name ?? undefined],
    ["SNMP description", snmp?.sys_descr ?? undefined],
    ["SNMP version", target.type === "snmp" ? target.protocol ?? "v2c" : undefined],
    ["SNMP interfaces", snmp?.interfaces?.length],
    ...Object.entries(inventoryLabels).map(([field, label]): [string, string | undefined] =>
      [label, inventory?.[field as InventoryField]]),
  ];

  return <section className="target-overview" aria-label="Target overview">
    <dl className="target-overview-grid">
      {fields.filter(([, value]) => value != null && value !== "").map(([name, value]) => (
        <div key={name}><dt>{name}</dt><dd>{value}</dd></div>
      ))}
    </dl>
    {snmp?.error && <p className="form-problem">{snmp.error}{snmp.hint ? ` ${snmp.hint}` : ""}</p>}
    {targetAlerts.length > 0 && <details className="noc-disclosure">
      <summary>Active alerts for this target ({targetAlerts.length})</summary>
      <ul className="noc-report-list">{targetAlerts.map(alert => <li key={alert.id}>{alert.message}</li>)}</ul>
    </details>}
  </section>;
}
