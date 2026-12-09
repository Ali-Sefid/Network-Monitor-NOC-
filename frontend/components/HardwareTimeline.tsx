"use client";
import { useState } from "react";
import { readHardwareEvents, type HardwareEvent, type Target } from "@/lib/api";

function advice(message: string) {
  if (/power supply.*(input lost|fail|lost input)|power redundancy lost/i.test(message))
    return "Possible power feed loss. Check the indicated PSU, cable and PDU outlet, then verify redundancy.";
  if (/storage path.*(lost|down)|lost access to volume|all paths down/i.test(message))
    return "Possible storage path failure. Compare HBA, switch and array events at this time and verify alternate paths.";
  if (/overheat|temperature.*(critical|threshold exceeded)/i.test(message))
    return "Possible cooling fault. Check inlet temperature, airflow and fan status.";
  if (/out of space|no space left/i.test(message))
    return "Possible capacity exhaustion. Check datastore free space and snapshot growth.";
  return null;
}

function imported(text: string, file: string): HardwareEvent[] {
  if (file.toLowerCase().endsWith(".json")) {
    const data = JSON.parse(text);
    const rows = Array.isArray(data) ? data : data?.Members;
    if (!Array.isArray(rows)) throw Error("Use a Redfish Entries JSON export or a plain text log.");
    return rows.filter(r => typeof r?.Message === "string").slice(-500).map(r =>
      ({ time: String(r.Created ?? ""), source: file, message: r.Message.slice(0, 2000) }));
  }
  return text.split(/\r?\n/).filter(s => s.trim()).slice(-500).map(line => ({
    time: line.match(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?/)?.[0] ?? "",
    source: file, message: line.slice(0, 2000),
  }));
}

export default function HardwareTimeline({ targets }: { targets: Target[] }) {
  const [events, setEvents] = useState<HardwareEvent[]>([]);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const sources = targets.filter(t => (t.type === "ilo" && t.transport !== "snmp") || (t.type === "vmware" && t.kind === "host"));
  async function load(read: () => Promise<HardwareEvent[]>) {
    setBusy(true);
    try {
      const rows = await read();
      setNote(rows.length ? `Read ${rows.length} entries.` : "No entries returned.");
      setEvents(previous => {
        const unique = new Map([...previous, ...rows].map(r => [JSON.stringify(r), r]));
        return Array.from(unique.values()).sort((a,b) => (Date.parse(b.time) || 0) - (Date.parse(a.time) || 0)).slice(0, 1000);
      });
    } catch (e) { setNote(e instanceof Error ? e.message : "Could not read log."); }
    finally { setBusy(false); }
  }
  return <details className="noc-disclosure"><summary>Hardware event timeline</summary>
    <p>Read ESXi configuration events or the first page of iLO system logs. Import ESXi text logs or Redfish Entries JSON to compare events from both sources.</p>
    {sources.map(t => <button key={t.name} className="btn small ghost" disabled={busy || t.paused} onClick={() => load(async () =>
      (await readHardwareEvents(t.name)).events.map(e => ({...e, source: t.name + " · " + e.source}))) }>Read {t.name}</button>)}
    <label className="field">Import logs (2 MB per file, last 500 entries)<input type="file" multiple accept=".log,.txt,.json" disabled={busy} onChange={event => {
      const files = Array.from(event.target.files ?? []);
      event.target.value = "";
      if (files.length) void load(async () => {
        if (files.length > 8 || files.some(f => f.size > 2000000)) throw Error("Choose up to eight files of 2 MB each.");
        return (await Promise.all(files.map(async f => imported(await f.text(), f.name)))).flat();
      });
    }}/></label>
    <p role="status">{note}</p>
    {events.length > 0 && <ol>{events.map(e => <li key={JSON.stringify(e)} style={{overflowWrap:"anywhere"}}>
      <strong>{e.source}</strong> · {e.time || "Time unavailable"}<div>{e.message}</div>
      {advice(e.message) && <p>{advice(e.message)}</p>}
    </li>)}</ol>}
  </details>;
}
