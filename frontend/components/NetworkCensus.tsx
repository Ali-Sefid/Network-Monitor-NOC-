"use client";

import { useEffect, useState } from "react";
import { fetchCensus, importCensus, saveCensusOwner, type CensusSnapshot } from "@/lib/api";

const PAGE = 20;
const MAX_FILE = 256_000;
const labels = {
  baseline: "First snapshot", new: "New since last import", moved: "IP changed",
  ambiguous: "Address conflict", unchanged: "Seen before", returned: "Returned",
};

export default function NetworkCensus({ range, onSnapshot }: {
  range: string; onSnapshot: (snapshot: CensusSnapshot) => void;
}) {
  const [snapshot, setSnapshot] = useState<CensusSnapshot | null>(null);
  const [filter, setFilter] = useState("all");
  const [limit, setLimit] = useState(PAGE);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const request = new AbortController();
    const timer = window.setTimeout(() => {
      fetchCensus(range, request.signal).then(setSnapshot).catch(() => {
        if (!request.signal.aborted) setError("Could not load DHCP snapshots.");
      });
    }, 250);
    return () => { window.clearTimeout(timer); request.abort(); };
  }, [range]);
  useEffect(() => { if (snapshot) onSnapshot(snapshot); }, [snapshot, onSnapshot]);

  async function update(save: () => Promise<CensusSnapshot>) {
    setBusy(true);
    setError("");
    try { setSnapshot(await save()); }
    catch (e) { setError(e instanceof Error ? e.message : "Could not update the census."); }
    finally { setBusy(false); }
  }

  const leases = (snapshot?.leases ?? []).filter(lease =>
    filter === "unowned" ? !lease.owner : filter === "all" || lease.change === filter);
  return <details className="dis-deep network-intelligence">
    <summary>Network Census</summary>
    <p className="hint">Import an active DHCP lease CSV with ip and mac columns. The hostname column is optional. Aurora compares the two most recent distinct imports for {range}.</p>
    <form className="intel-controls" onSubmit={event => {
      event.preventDefault();
      const form = event.currentTarget;
      const file = new FormData(form).get("leases");
      if (!(file instanceof File) || !file.size) { setError("Choose a lease CSV first."); return; }
      if (file.size > MAX_FILE) { setError("CSV must be 256 KB or smaller."); return; }
      void update(async () => {
        const next = await importCensus(range, await file.text());
        form.reset();
        return next;
      });
    }}>
      <label className="field">DHCP lease CSV<input className="input" type="file" name="leases" accept=".csv,text/csv" required /></label>
      <button className="btn small" disabled={busy}>Import leases</button>
    </form>
    {error && <p className="form-problem" role="alert">{error}</p>}
    {snapshot?.imported_at != null && <>
      <div className="intel-controls">
        <p className="hint">{snapshot.leases.length} leases · Imported {new Date(snapshot.imported_at * 1000).toLocaleString()}</p>
        <select className="select" aria-label="Filter census leases" value={filter}
          onChange={event => { setFilter(event.target.value); setLimit(PAGE); }}>
          <option value="all">All leases</option>
          <option value="new">New devices</option>
          <option value="moved">Changed IP</option>
          <option value="returned">Returned devices</option>
          <option value="ambiguous">Address conflicts</option>
          <option value="unowned">Needs owner</option>
        </select>
      </div>
      {leases.length === 0 && <p className="hint">No leases match this filter.</p>}
      <ul className="intel-list">
        {leases.slice(0, limit).map(lease => <li key={`${lease.mac}-${lease.ip}`}>
          <strong>{lease.hostname || lease.ip}</strong>
          <span className="hint mono">{lease.ip} · {lease.mac}</span>
          <span className="dis-flag">{labels[lease.change]}{lease.previous_ip && ` · Was ${lease.previous_ip}`}</span>
          <form className="intel-controls" onSubmit={event => {
            event.preventDefault();
            const owner = String(new FormData(event.currentTarget).get("owner") ?? "");
            void update(() => saveCensusOwner(range, lease.mac, owner));
          }}>
            <input className="input" name="owner" aria-label={`Owner of ${lease.hostname || lease.ip}`}
              placeholder="Owner or team" key={lease.owner} defaultValue={lease.owner} maxLength={120} />
            <button type="submit" className="btn small ghost" disabled={busy}>Save owner</button>
          </form>
        </li>)}
      </ul>
      {leases.length > limit && <button className="btn small ghost" onClick={() => setLimit(limit + PAGE)}>Show more leases</button>}
    </>}
  </details>;
}
