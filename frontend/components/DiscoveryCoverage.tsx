"use client";

import { useEffect, useState } from "react";
import { fetchDiscoveryCoverage, type DiscoveryCoverageRow } from "@/lib/api";

export default function DiscoveryCoverage({ range, revision, sweeping, onSelect }: {
  range: string; revision: string; sweeping: boolean; onSelect: (range: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [rows, setRows] = useState<DiscoveryCoverageRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(false);
  const [reload, setReload] = useState(0);

  useEffect(() => {
    if (!open) return;
    const request = new AbortController();
    setLoading(true);
    setError(false);
    fetchDiscoveryCoverage(range, request.signal).then(result => {
      if (!request.signal.aborted) { setRows(result); setLoading(false); }
    }).catch(() => {
      if (!request.signal.aborted) { setError(true); setLoading(false); }
    });
    return () => request.abort();
  }, [open, range, revision, reload]);

  return <details className="dis-deep network-intelligence" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Discovery Coverage Map</summary>
    <p className="hint">Compare completed sweep coverage and saved device evidence across the selected and saved ranges.</p>
    {open && <>
      <button className="btn small ghost" disabled={loading} onClick={() => setReload(value => value + 1)}>Refresh coverage</button>
      {error && <p className="form-problem" role="alert">Could not load discovery coverage.</p>}
      {loading && <p role="status" className="hint">Loading coverage…</p>}
      <ul className="intel-list">
        {rows.map(row => <li key={row.range}>
          <div className="intel-controls">
            <strong>{row.label || row.range}</strong>
            {row.label && <span className="mono">{row.range}</span>}
            {row.range !== range && <button className="btn small ghost" disabled={sweeping}
              onClick={() => onSelect(row.range)}>Use range</button>}
          </div>
          <label className="coverage-meter">
            <span>{row.swept} / {row.total} addresses swept</span>
            <progress value={row.swept} max={row.total} />
          </label>
          <div className="intel-controls">
            <span className="dis-flag">{row.sweep_seen} discovered</span>
            <span className="dis-flag">{row.dhcp_seen} DHCP</span>
            <span className="dis-flag">{row.neighbor_seen} neighbors</span>
            <span className="hint">{row.observed} unique observed</span>
          </div>
          {row.last_sweep != null && <span className="hint">Latest overlapping sweep · {new Date(row.last_sweep * 1000).toLocaleString()}</span>}
        </li>)}
      </ul>
    </>}
  </details>;
}
