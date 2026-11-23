"use client";

import { useState } from "react";
import Icon from "@/components/Icon";
import type { DeviceInventory, InventoryField, TopoGraph, TopoNode } from "@/lib/api";

const fields: ReadonlyArray<{ key: InventoryField; label: string; maxLength: number }> = [
  { key: "site", label: "Site", maxLength: 120 },
  { key: "vlan", label: "VLAN", maxLength: 80 },
  { key: "role", label: "Role", maxLength: 120 },
  { key: "owner", label: "Owner", maxLength: 120 },
  { key: "serial_number", label: "Serial number", maxLength: 120 },
  { key: "notes", label: "Notes", maxLength: 2000 },
];

export default function DeviceInventoryPanel({ graph, selected, busy, onSelect, onEdit, onExport }: {
  graph: TopoGraph;
  selected: TopoNode | null;
  busy: boolean;
  onSelect: (id: string) => void;
  onEdit: (id: string, inventory: DeviceInventory) => void;
  onExport: () => void;
}) {
  const [search, setSearch] = useState("");
  const words = search.trim().toLowerCase().split(/\s+/);
  const matches = graph.nodes.filter((node) => {
    const text = [node.label, node.address, node.type, node.target, ...Object.values(node.inventory ?? {})]
      .join(" ").toLowerCase();
    return words.every((word) => text.includes(word));
  });
  // Keep the edited device in the list even when a filter hides it, otherwise the
  // select falls back to "nothing selected" while the fields below still write to it.
  const listed = selected && !matches.some((node) => node.id === selected.id)
    ? [selected, ...matches] : matches;

  return (
    <section className="ts-sec topo-inventory" aria-labelledby="device-inventory-heading">
      <h3 className="ts-head" id="device-inventory-heading">Device inventory</h3>
      {graph.nodes.length === 0 ? <p>Add a device to the map to document it.</p> : (
        <>
          <label className="search inv-search">
            <Icon name="search" size={15} />
            <input id="inventory-search" value={search} placeholder="Search name, address, VLAN, owner…"
              aria-label="Find a device" onChange={(event) => setSearch(event.target.value)} />
          </label>
          <div className="field">
            <label htmlFor="inventory-device">Inventory device ({matches.length})</label>
            <select className="select" id="inventory-device"
              value={listed.some((node) => node.id === selected?.id) ? selected?.id : ""}
              onChange={(event) => onSelect(event.target.value)}>
              <option value="" disabled>{listed.length ? "Select a device" : "No matching devices"}</option>
              {listed.map((node) => (
                <option key={node.id} value={node.id}>
                  {node.label}{node.address && node.address !== node.label ? ` · ${node.address}` : ""}
                </option>
              ))}
            </select>
          </div>
          {selected && (
            <fieldset className="topo-inventory-fields" disabled={busy} key={selected.id}>
              <legend>{selected.label}</legend>
              {fields.map(({ key, label, maxLength }) => {
                const id = `inventory-${key}`;
                const props = {
                  id, maxLength, className: "input", value: selected.inventory?.[key] ?? "",
                  onChange: (event: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
                    onEdit(selected.id, { ...selected.inventory, [key]: event.target.value }),
                };
                return <div className="field" key={key}>
                  <label htmlFor={id}>{label}</label>
                  {key === "notes" ? <textarea {...props} rows={3} /> : <input {...props} />}
                </div>;
              })}
              <p>Use Save changes to keep inventory edits.</p>
            </fieldset>
          )}
          <button type="button" className="btn small ghost" onClick={onExport}>Export inventory + topology (JSON)</button>
        </>
      )}
    </section>
  );
}
