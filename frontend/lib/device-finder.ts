import { containsAddress, parseIpv4Address } from "./cidr";
import type { CDPNeighbor, CensusSnapshot, DiscoveredHost, LLDPNeighbor, TopoGraph } from "./api";

export const deviceRoles = {
  router: "Router",
  switch: "Switch / bridge",
  firewall: "Firewall",
  ap: "Access point",
  server: "Server",
  phone: "IP phone",
  network: "Other network device",
  host: "Host",
} as const;
export type DeviceRole = keyof typeof deviceRoles;
type Source = "CDP" | "LLDP" | "Topology" | "Sweep" | "Hostname hint" | "DHCP";
type Evidence = { source: Source; detail: string; seenAt?: number };
type Finding = { role: DeviceRole; source: Source };
export type FoundDevice = { ip: string; name: string; roles: Finding[]; evidence: Evidence[] };

const advertisedRoles: Partial<Record<string, DeviceRole>> = {
  router: "router", switch: "switch", bridge: "switch", "sr bridge": "switch",
  "wlan ap": "ap", telephone: "phone", phone: "phone", firewall: "firewall",
  "transparent bridge": "switch", "source route bridge": "switch",
  repeater: "network", docsis: "network", host: "host", station: "host",
};
const savedRoles: Partial<Record<string, DeviceRole>> = {
  router: "router", switch: "switch", firewall: "firewall", ap: "ap", server: "server", host: "host",
};
const hostnameHints: Array<[DeviceRole, RegExp]> = [
  ["router", /(?:^|[-_])(?:router|rtr|gateway|gw)\d*(?:$|[-_])/i],
  ["switch", /(?:^|[-_])(?:switch|sw)\d*(?:$|[-_])/i],
  ["firewall", /(?:^|[-_])(?:firewall|fw)\d*(?:$|[-_])/i],
  ["ap", /(?:^|[-_])(?:ap|wap|access-point)\d*(?:$|[-_])/i],
  ["server", /(?:^|[-_])(?:server|srv|nas|esxi)\d*(?:$|[-_])/i],
];
const sourcePriority: Record<Source, number> = { CDP: 0, LLDP: 0, Topology: 1, "Hostname hint": 2, Sweep: 3, DHCP: 3 };

export function findDevices(
  range: string, hosts: DiscoveredHost[], cdp: CDPNeighbor[], lldp: LLDPNeighbor[], graph: TopoGraph, census: CensusSnapshot | null,
): FoundDevice[] {
  const devices = new Map<string, FoundDevice>();

  function record(ip: string | null, name: string | null, evidence: Evidence, roles: DeviceRole[] = []) {
    if (!ip || !containsAddress(range, ip)) return;
    const device = devices.get(ip) ?? { ip, name: "", roles: [], evidence: [] };
    if (!device.name && name && name !== ip) device.name = name;
    device.evidence.push(evidence);
    for (const role of roles) {
      const previous = device.roles.find(item => item.role === role);
      if (!previous) device.roles.push({ role, source: evidence.source });
      else if (sourcePriority[evidence.source] < sourcePriority[previous.source]) previous.source = evidence.source;
    }
    devices.set(ip, device);
  }

  function addNeighbor(source: "CDP" | "LLDP", row: CDPNeighbor | LLDPNeighbor, identity: string) {
    const roles = row.capabilities.flatMap(capability => {
      const key = capability.trim().toLowerCase();
      const role = Object.hasOwn(advertisedRoles, key) ? advertisedRoles[key] : undefined;
      return role ? [role] : [];
    });
    const via = [row.device, row.local_port].filter(Boolean).join(" · ");
    const detail = [via, ...row.capabilities, identity].filter(Boolean).join(" · ");
    record(row.neighbor_ip?.trim() || null, row.neighbor_device, { source, detail, seenAt: row.seen_at }, roles);
  }

  for (const row of lldp) if (!row.is_mock) addNeighbor("LLDP", row, row.sys_desc);
  for (const row of cdp) if (!row.is_mock) addNeighbor("CDP", row, row.platform);
  for (const node of graph.nodes) {
    const role = savedRoles[node.type];
    if (node.address) record(node.address.trim(), node.label, { source: "Topology", detail: node.label }, role ? [role] : []);
  }
  for (const host of hosts) {
    record(host.ip, host.hostname, { source: "Sweep", detail: host.hostname ?? "", seenAt: host.last_seen });
  }
  for (const lease of census?.leases ?? []) {
    if (lease.change === "ambiguous") continue;
    record(lease.ip, lease.hostname, {
      source: "DHCP", detail: [lease.mac, lease.hostname, lease.owner].filter(Boolean).join(" · "),
      seenAt: census?.imported_at ?? undefined,
    });
  }
  for (const device of devices.values()) {
    // A station/host advertisement does not establish whether the machine is a server.
    if (!device.roles.some(item => item.role !== "host")) {
      const firstLabel = device.name.split(".")[0];
      const guessed = hostnameHints.find(([, pattern]) => pattern.test(firstLabel))?.[0];
      if (guessed) record(device.ip, device.name, { source: "Hostname hint", detail: device.name }, [guessed]);
    }
    device.roles.sort((a, b) => sourcePriority[a.source] - sourcePriority[b.source]);
    device.evidence.sort((a, b) => (b.seenAt ?? 0) - (a.seenAt ?? 0));
  }
  const rank = (device: FoundDevice) =>
    device.roles.find(item => item.role !== "host") ? 0 : device.roles.length ? 1 : 2;
  return [...devices.values()].sort((a, b) =>
    rank(a) - rank(b) || (parseIpv4Address(a.ip) ?? 0) - (parseIpv4Address(b.ip) ?? 0));
}
