"use client";

import { useEffect, useState } from "react";
import { captureCableHistory, fetchCableHistory, type CableHistory } from "@/lib/api";

const date = (value: number) => new Date(value * 1000).toLocaleString();
const PAGE = 15;

export default function CableMoveHistory({ querying }: { querying: boolean }) {
  const [history, setHistory] = useState<CableHistory | null>(null);
  const [limit, setLimit] = useState(PAGE);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const request = new AbortController();
    fetchCableHistory(request.signal).then(setHistory).catch(() => {
      if (!request.signal.aborted) setError("Could not load cable move history.");
    });
    return () => request.abort();
  }, []);

  async function capture() {
    setBusy(true);
    setError("");
    try { setHistory(await captureCableHistory()); }
    catch (e) { setError(e instanceof Error ? e.message : "Could not capture neighbor locations."); }
    finally { setBusy(false); }
  }

  return <details className="dis-deep network-intelligence">
    <summary>Cable Move History</summary>
    <p className="hint">Refresh CDP or LLDP on the relevant switches, then capture their port reports. Aurora keeps up to 100 moves seen between captures.</p>
    <div className="intel-controls">
      <button className="btn small" disabled={busy || querying} onClick={() => void capture()}>Capture neighbor locations</button>
      {history?.captured_at != null && <span className="hint">{history.neighbors} uniquely located · {date(history.captured_at)}</span>}
    </div>
    {error && <p className="form-problem" role="alert">{error}</p>}
    {history && (history.moves.length ? <>
      <ul className="intel-list">
        {history.moves.slice(0, limit).map((move, index) => <li key={index}>
          <strong>{move.name}</strong>
          <span>From {move.before.device} · {move.before.port} <span className="hint">({date(move.before.seen_at)})</span></span>
          <span>To {move.after.device} · {move.after.port} <span className="hint">({date(move.after.seen_at)})</span></span>
        </li>)}
      </ul>
      {history.moves.length > limit && <button className="btn small ghost" onClick={() => setLimit(limit + PAGE)}>Show more moves</button>}
    </> : <p className="hint">{history.captured_at == null ? "Capture a baseline to start comparing locations." : "No moves recorded between captures."}</p>)}
  </details>;
}
