"use client";

import { useMemo, useState } from "react";
import Icon from "@/components/Icon";
import type { CDPNeighbor, CensusSnapshot, DiscoveredHost, LLDPNeighbor, TopoGraph } from "@/lib/api";
import { parseCidr } from "@/lib/cidr";
import { deviceRoles, findDevices, type DeviceRole } from "@/lib/device-finder";

const PAGE_SIZE = 30;
type RoleFilter = "all" | "unclassified" | DeviceRole;

export default function DeviceFinder({ range, hosts, cdp, lldp, graph, census }: {
  range: string;
  hosts: DiscoveredHost[];
  cdp: CDPNeighbor[];
  lldp: LLDPNeighbor[];
  graph: TopoGraph;
  census: CensusSnapshot | null;
}) {
  const [filter, setFilter] = useState<RoleFilter>("all");
  const [limit, setLimit] = useState(PAGE_SIZE);
  const network = parseCidr(range);
  const devices = useMemo(() => parseCidr(range) ? findDevices(range, hosts, cdp, lldp, graph, census) : [],
    [range, hosts, cdp, lldp, graph, census]);
  const filtered = devices.filter(device => filter === "all" ||
    (filter === "unclassified" ? device.roles.length === 0 : device.roles.some(item => item.role === filter)));

  return <section className="dis-deep device-finder" aria-labelledby="device-finder-title">
    <div className="dis-deep-head">
      <span className="dis-deep-ico"><Icon name="network" size={18} /></span>
      <div className="dis-deep-title">
        <h3 id="device-finder-title">Device finder</h3>
        <p>Find infrastructure in the range above using sweeps, neighbor reports, topology, and DHCP leases.</p>
      </div>
    </div>
    {!network ? <p className="hint-text">Enter a valid IPv4 address, CIDR, or range to view devices.</p> :
      <>
        <div className="device-finder-toolbar">
          <span className="dis-cidr-tag">{network.network} · {devices.length} devices observed</span>
          <select className="select" aria-label="Filter device role" value={filter}
            onChange={event => { setFilter(event.target.value as RoleFilter); setLimit(PAGE_SIZE); }}>
            <option value="all">All roles</option>
            {Object.entries(deviceRoles).map(([role, label]) => <option key={role} value={role}>{label}</option>)}
            <option value="unclassified">Unclassified</option>
          </select>
        </div>
        {!devices.length ? <p className="hint-text">No saved observations in this range. Start a sweep above or query an authorized switch’s CDP or LLDP neighbors.</p> :
          !filtered.length ? <p className="hint-text">No devices match this role.</p> :
          <ul className="device-finder-list">
            {filtered.slice(0, limit).map(device => <li key={device.ip}>
              <div className="device-finder-row">
                <div><strong>{device.name || device.ip}</strong>
                  {device.name && <span className="mono">{device.ip}</span>}
                </div>
                <div className="device-finder-roles">
                  {device.roles.length ? device.roles.map(({ role, source }) =>
                    <span key={role} className="dis-flag">{source === "Hostname hint" ? "Possible " : ""}{deviceRoles[role]}</span>
                  ) : <span className="hint">Unclassified</span>}
                </div>
              </div>
              <details className="device-finder-evidence">
                <summary>Evidence · {[...new Set(device.evidence.map(item => item.source))].join(", ")}</summary>
                <ul>{device.evidence.map(({ source, detail, seenAt }, index) =>
                  <li key={index}><strong>{source}</strong>{detail && <> · {detail}</>}
                    {seenAt != null && <> · <time dateTime={new Date(seenAt * 1000).toISOString()}>{new Date(seenAt * 1000).toLocaleString()}</time></>}
                  </li>)}
                </ul>
              </details>
            </li>)}
          </ul>}
        {filtered.length > limit && <button className="btn small ghost" onClick={() => setLimit(limit + PAGE_SIZE)}>Show more devices</button>}
      </>}
  </section>;
}
