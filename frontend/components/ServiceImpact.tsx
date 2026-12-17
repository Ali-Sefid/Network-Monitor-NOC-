"use client";

import { useState } from "react";
import { archiveService, saveService, type MonitoredService, type Target, type TopoStatus } from "@/lib/api";

type Props = {
  services: MonitoredService[];
  states: Map<string, TopoStatus>;
  selected: number | null;
  onSelect: (id: number) => void;
};

function serviceState(service: MonitoredService, states: Props["states"]) {
  const down = service.targets.filter(target => states.get(target) === "down");
  const incomplete = service.targets.filter(target => !["up", "down"].includes(states.get(target) ?? "unknown"));
  return { down, incomplete };
}

function ServiceRow({ service, states, selected, onSelect }: Omit<Props, "services"> & { service: MonitoredService }) {
  const { down, incomplete } = serviceState(service, states);
  return <button type="button" className="service-map-row" aria-pressed={selected === service.id}
    onClick={() => onSelect(service.id)}>
    <strong>{service.name}</strong>
    <span className="hint">{service.owner || "Unassigned owner"}</span>
    {down.length > 0 ? <span className="badge down">Dependency down</span> :
      incomplete.length > 0 ? <span className="badge unknown">Incomplete readings</span> :
        <span className="badge up">Dependencies up</span>}
    {down.length > 0 && <span className="hint">{down.join(", ")}</span>}
    {incomplete.length > 0 && <span className="hint">No status for {incomplete.join(", ")}</span>}
  </button>;
}

export function ReplayServiceImpact({ services, states, selected, onSelect }: Props) {
  const active = services.filter(service => !service.archived);
  const affected = active.filter(service => serviceState(service, states).down.length > 0);
  if (!active.length) return null;
  const incomplete = active.filter(service => serviceState(service, states).incomplete.length > 0).length;
  return <section className="ts-sec" aria-label="Replay service impact">
    <h3>Service impact · {affected.length}</h3>
    <p className="hint">Current service dependencies at the selected time.</p>
    {incomplete > 0 && <p className="hint">{incomplete} services have incomplete dependency readings.</p>}
    {affected.length ? <ul className="intel-list">{affected.map(service => <li key={service.id}>
      <ServiceRow service={service} states={states} selected={selected} onSelect={onSelect} />
    </li>)}</ul> : <p className="hint">No recorded dependency failures at this time.</p>}
  </section>;
}

const blank = { id: null, name: "", owner: "", targets: [] as string[] };
type Editor = Omit<typeof blank, "id"> & { id: number | null };

export default function ServiceImpact({ services, states, selected, onSelect, targets, onChange, error: loadError, onRetry }: Props & {
  targets: Target[]; onChange: (rows: MonitoredService[]) => void; error: boolean; onRetry: () => void;
}) {
  const [draft, setDraft] = useState<Editor | null>(null);
  const [query, setQuery] = useState("");
  const [archives, setArchives] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const visible = services.filter(service => Boolean(service.archived) === archives);
  const options = [...new Set([...targets.map(target => target.name), ...(draft?.targets ?? [])])]
    .sort().filter(name => name.toLowerCase().includes(query.toLowerCase()));

  async function update(change: () => Promise<MonitoredService[]>) {
    setBusy(true);
    setError("");
    try { onChange(await change()); setDraft(null); }
    catch (e) { setError(e instanceof Error ? e.message : "Could not save service."); }
    finally { setBusy(false); }
  }

  function edit(service?: MonitoredService) {
    setDraft(service ? { id: service.id, name: service.name, owner: service.owner, targets: service.targets } : blank);
    setQuery("");
    setError("");
  }

  return <details className="ts-sec service-impact">
    <summary>Service Impact Map</summary>
    <p className="hint">Assign monitored dependencies and select a service to highlight its devices.</p>
    <div className="intel-controls">
      <button className="btn small" disabled={busy || loadError} onClick={() => edit()}>Add service</button>
      <label><input type="checkbox" checked={archives} onChange={event => setArchives(event.target.checked)} /> Archived</label>
    </div>
    {loadError && <p className="form-problem" role="alert">Could not load services. <button className="btn small ghost" onClick={onRetry}>Retry</button></p>}
    {error && <p className="form-problem" role="alert">{error}</p>}
    {draft && <form className="service-editor" onSubmit={event => {
      event.preventDefault();
      void update(() => saveService(draft.id, { name: draft.name, owner: draft.owner, targets: draft.targets }));
    }}>
      <label className="field">Service name<input className="input" required maxLength={100} value={draft.name}
        onChange={event => setDraft({ ...draft, name: event.target.value })} /></label>
      <label className="field">Owner or team<input className="input" maxLength={120} value={draft.owner}
        onChange={event => setDraft({ ...draft, owner: event.target.value })} /></label>
      <fieldset>
        <legend>Monitored dependencies ({draft.targets.length})</legend>
        <input className="input" value={query} onChange={event => setQuery(event.target.value)} aria-label="Filter dependency targets" placeholder="Filter targets" />
        <div className="service-dependencies">
          {options.map(name => <label key={name}>
            <input type="checkbox" checked={draft.targets.includes(name)} onChange={event => setDraft({
              ...draft, targets: event.target.checked ? [...draft.targets, name] : draft.targets.filter(target => target !== name),
            })} />{name}
          </label>)}
          {options.length === 0 && <span className="hint">No matching monitored targets.</span>}
        </div>
      </fieldset>
      <div className="intel-controls">
        <button className="btn small" disabled={busy || !draft.targets.length}>Save service</button>
        <button type="button" className="btn small ghost" disabled={busy} onClick={() => { setDraft(null); setError(""); }}>Cancel</button>
      </div>
    </form>}
    <ul className="intel-list">{visible.map(service => <li key={service.id}>
      {service.archived ? <strong>{service.name}</strong> : <ServiceRow service={service} states={states} selected={selected} onSelect={onSelect} />}
      <div className="intel-controls">
        {!service.archived && <button className="btn small ghost" disabled={busy} onClick={() => edit(service)}>Edit</button>}
        <button className="btn small ghost" disabled={busy}
          onClick={() => void update(() => archiveService(service.id, !service.archived))}>{service.archived ? "Restore" : "Archive"}</button>
      </div>
    </li>)}</ul>
  </details>;
}
