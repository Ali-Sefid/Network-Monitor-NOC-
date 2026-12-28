"use client";

import { useEffect, useState } from "react";
import Icon from "@/components/Icon";
import type { Notify } from "@/components/Toast";
import {
  fetchLocalNeighbors, fetchTopology, findLocalNeighbors, saveTopology,
  type LocalNeighbor, type LocalNeighborResult, type NeighborInterface, type TopoGraph,
} from "@/lib/api";

const interfaceKey = (network: NeighborInterface) => `${network.name} / ${network.address}`;

function onMap(graph: TopoGraph, neighbor: LocalNeighbor) {
  return graph.nodes.some(node =>
    (node.meta?.neighbor_mac ?? node.meta?.mndp_mac) === neighbor.mac
      || (neighbor.ip !== null && node.address === neighbor.ip),
  );
}

export default function NeighborDiscovery({ graph, notify, onMapChanged, onOpenTopology }: {
  graph: TopoGraph;
  notify: Notify;
  onMapChanged: () => Promise<void>;
  onOpenTopology: () => void;
}) {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [networks, setNetworks] = useState<NeighborInterface[]>([]);
  const [selected, setSelected] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [result, setResult] = useState<LocalNeighborResult | null>(null);
  const [listenSeconds, setListenSeconds] = useState(8);
  const [busy, setBusy] = useState(false);
  const [mapping, setMapping] = useState<string | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    const request = new AbortController();
    fetchLocalNeighbors(request.signal).then(data => {
      setEnabled(data.enabled);
      setNetworks(data.interfaces);
      setListenSeconds(data.listen_seconds);
      setSelected(data.interfaces.length === 1 ? interfaceKey(data.interfaces[0]) : "");
      setResult(data.result);
    }).catch(() => {
      if (!request.signal.aborted) setError("Could not load local network interfaces.");
    });
    return () => request.abort();
  }, []);

  const network = networks.find(item => interfaceKey(item) === selected);

  async function find() {
    if (!network || !authorized || busy) return;
    setBusy(true);
    setError("");
    try {
      setResult(await findLocalNeighbors(network));
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Could not find neighbors.");
    } finally {
      setBusy(false);
    }
  }

  async function addToMap(neighbor: LocalNeighbor) {
    setMapping(neighbor.mac);
    try {
      const current = await fetchTopology();
      if (onMap(current, neighbor)) {
        await onMapChanged();
        return;
      }
      const bottom = current.nodes.reduce((y, node) => Math.max(y, node.y), 0);
      await saveTopology({ ...current, nodes: [...current.nodes, {
        id: `neighbor-${neighbor.mac}`,
        type: "generic",
        label: neighbor.identity || neighbor.board || neighbor.ip || neighbor.mac,
        address: neighbor.ip ?? "",
        x: 0,
        y: current.nodes.length ? bottom + 160 : 0,
        meta: {
          neighbor_mac: neighbor.mac, protocols: neighbor.protocols ?? ["MNDP"],
          platform: neighbor.platform, version: neighbor.version, board: neighbor.board,
        },
      }] });
      await onMapChanged();
      notify("Neighbor added to Topology. Draw a link once you know how it is connected.", "success");
    } catch (problem) {
      notify(problem instanceof Error ? problem.message : "Could not add the neighbor to Topology.", "error");
    } finally {
      setMapping(null);
    }
  }

  return <section className="dis-deep dis-mndp" aria-labelledby="neighbor-discovery-heading">
    <div className="dis-deep-head">
      <span className="dis-deep-ico"><Icon name="network" size={18} /></span>
      <div className="dis-deep-title">
        <h3 id="neighbor-discovery-heading">Neighbor discovery</h3>
        <p>Find devices that announce CDP, LLDP, or MNDP on Aurora’s local link.</p>
      </div>
    </div>
    {enabled === false && <p className="hint-text">LAN discovery is unavailable in this deployment.</p>}
    {enabled && !networks.length && <p className="hint-text">No active private IPv4 interface is available on the Aurora server.</p>}
    {enabled && networks.length > 0 && <>
      <div className="dis-deep-opts">
        <label className="field">Aurora network interface
          <select className="input" value={selected} disabled={busy} onChange={event => {
            setSelected(event.target.value);
            setAuthorized(false);
          }}>
            <option value="" disabled>Choose an interface</option>
            {networks.map(item => <option key={interfaceKey(item)} value={interfaceKey(item)}>
              {item.name} · {item.address} ({item.subnet})
            </option>)}
          </select>
        </label>
      </div>
      <div className="dis-deep-foot">
        <label className="dis-deep-auth"><input type="checkbox" checked={authorized}
          disabled={!network || busy} onChange={event => setAuthorized(event.target.checked)} />
          I am authorized to discover devices on this network
        </label>
        <button type="button" className="btn primary" disabled={!network || !authorized || busy} onClick={() => void find()}>
          <Icon name="radar" size={16} />{busy ? "Finding neighbors…" : "Find neighbors"}
        </button>
      </div>
    </>}
    {busy && <p className="hint-text" role="status">Listening for neighbors. This takes up to {listenSeconds} seconds.</p>}
    {error && <p className="dis-err" role="alert">{error}</p>}
    {result && <div className="dis-mndp-results">
      <p className="hint-text" role="status">
        {result.neighbors.length} {result.neighbors.length === 1 ? "neighbor" : "neighbors"} on {result.network.subnet}
        {" · "}{new Date(result.checked_at * 1000).toLocaleString()}
        {result.limit_reached ? " · Result limit reached" : ""}
      </p>
      {result.warnings?.map(warning => <p key={warning} className="hint-text">{warning}</p>)}
      {!result.neighbors.length && <p className="hint-text">No announcements received. Check that discovery is enabled on the device and that it is visible from Aurora’s interface.</p>}
      {!!result.neighbors.length && <div className="dis-mndp-scroll">
        <table className="dis-mndp-table">
          <thead><tr><th>Identity</th><th>IP address</th><th>MAC address</th><th>Protocol</th><th>Device details</th><th>Topology</th></tr></thead>
          <tbody>{result.neighbors.map(row => <tr key={row.mac}>
            <td><strong>{row.identity || "Unnamed device"}</strong>{row.interface && <small>{row.interface}</small>}</td>
            <td>{row.ip || "—"}</td><td>{row.mac}</td>
            <td>{(row.protocols ?? ["MNDP"]).join(", ")}</td>
            <td>{row.board || row.platform || "—"}{row.version && <small>{row.version}</small>}</td>
            <td>{onMap(graph, row)
              ? <button type="button" className="btn small ghost" onClick={onOpenTopology}>On map</button>
              : <button type="button" className="btn small ghost" disabled={mapping !== null}
                onClick={() => void addToMap(row)}>{mapping === row.mac ? "Adding…" : "Add to map"}</button>}</td>
          </tr>)}</tbody>
        </table>
      </div>}
    </div>}
  </section>;
}
