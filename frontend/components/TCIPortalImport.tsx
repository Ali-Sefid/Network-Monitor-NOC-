"use client";

import { useEffect, useRef, useState } from "react";
import { closeTCISession, confirmTCISession, openTCISession, previewTCISession } from "@/lib/api";

const format = new Intl.DateTimeFormat("en-u-ca-persian-nu-latn", {
  year: "numeric", month: "numeric", day: "numeric", timeZone: "UTC",
});

function gregorianDate(value: string) {
  const [year, month, day] = value.split("/").map(Number);
  const target = year * 10000 + month * 100 + day;
  const dayMs = 86400000;
  let start = Date.UTC(year + 621, 0, 1) / dayMs;
  let end = Date.UTC(year + 622, 11, 31) / dayMs;
  while (start <= end) {
    const middle = Math.floor((start + end) / 2);
    const date = new Date(middle * dayMs);
    const parts = new Map(format.formatToParts(date).map(part => [part.type, Number(part.value)]));
    const key = parts.get("year")! * 10000 + parts.get("month")! * 100 + parts.get("day")!;
    if (key === target) return date.toISOString().slice(0, 10);
    if (key < target) start = middle + 1;
    else end = middle - 1;
  }
  throw Error("The subscription end date from TCI is invalid.");
}

export default function TCIPortalImport({entryId, onApply}: {entryId?: string; onApply: (balance: number, expiresOn: string) => void}) {
  const token = useRef("");
  const mounted = useRef(false);
  const [connected, setConnected] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [preview, setPreview] = useState<{balance: number; persian: string; date: string} | null>(null);

  function close() {
    if (token.current) void closeTCISession(token.current).catch(() => {});
    token.current = "";
  }

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; close(); };
  }, []);

  async function run(read: boolean) {
    setBusy(true);
    setError("");
    setPreview(null);
    try {
      if (read) {
        const data = await previewTCISession(token.current);
        setPreview({balance: data.remaining_gb, persian: data.persian_end_date, date: gregorianDate(data.persian_end_date)});
      } else {
        const {session} = await openTCISession(entryId);
        if (!mounted.current) {
          void closeTCISession(session).catch(() => {});
          return;
        }
        token.current = session;
        setConnected(true);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "The TCI browser could not complete the request.");
    } finally { setBusy(false); }
  }

  return <section className="noc-controls" aria-label="TCI browser import">
    {connected ? <>
      <p className="hint">Sign in in the TCI window, open My Services (خدمات من), then Details (جزئیات) for the subscription.</p>
      <div className="ts-btn-row">
        <button type="button" className="btn small ghost" disabled={busy} onClick={() => run(true)}>{busy ? "Reading…" : "Read TCI balance"}</button>
        <button type="button" className="btn small ghost" disabled={busy} onClick={() => {close(); setConnected(false); setPreview(null); setError("");}}>Close TCI window</button>
      </div>
    </> : <button type="button" className="btn small ghost" disabled={busy} onClick={() => run(false)}>{busy ? "Opening…" : entryId ? "Connect TCI for daily refresh" : "Connect TCI portal"}</button>}
    {error && <p className="form-problem" role="alert">{error}</p>}
    {preview && <div role="status">
      <strong>TCI preview</strong>
      <p>Remaining traffic {preview.balance} GB</p>
      <p>Subscription end date {preview.persian} (Persian) · {preview.date} (Gregorian)</p>
      <button type="button" className="btn small primary" disabled={busy} onClick={async () => {
        setBusy(true); setError("");
        try {
          if (entryId) {
            await confirmTCISession(token.current);
            token.current = "";
          }
          onApply(preview.balance, preview.date);
          close(); setConnected(false); setPreview(null);
        } catch (e) {
          setError(e instanceof Error ? e.message : "Could not confirm the TCI connection.");
        } finally {setBusy(false);}
      }}>{entryId ? "Confirm and enable refresh" : "Use these values"}</button>
    </div>}
  </section>;
}
