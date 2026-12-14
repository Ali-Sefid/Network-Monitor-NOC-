"use client";

import { useEffect, useState } from "react";
import { CALENDAR_CATEGORIES, fetchCalendarEntries, ISP_PROVIDERS, saveCalendarEntry, type CalendarCategory, type CalendarEntry } from "@/lib/api";
import { download } from "@/lib/topology";
import TCIPortalImport from "@/components/TCIPortalImport";
import Icon from "@/components/Icon";

const blank: CalendarEntry = { id: "", category: "internet", name: "", provider: "TCI", expires_on: "", reset_on: null,
  remaining_gb: null, low_gb: null, checked_on: null, archived: false };
const portals = {
  TCI: [["TCI fiber portal", "https://myftth.tci.ir/service/"], ["Mokhaberat-e Man", "https://my.tci.ir/"], ["TCI ADSL portal", "https://adsl.tci.ir/"]],
  Shatel: [["MyShatel", "https://my.shatel.ir/"]],
} as const;
const persian = new Intl.DateTimeFormat("fa-IR-u-ca-persian", {dateStyle: "medium", timeZone: "UTC"});
const gregorian = new Intl.DateTimeFormat(undefined, {dateStyle: "medium", timeZone: "UTC"});
const iranDate = new Intl.DateTimeFormat("en-CA", {year:"numeric", month:"2-digit", day:"2-digit", timeZone:"Asia/Tehran"});

function formatDate(value: string) {
  const date = new Date(value);
  return <>{gregorian.format(date)} · <bdi lang="fa">{persian.format(date)}</bdi></>;
}

function exportCalendar(items: CalendarEntry[]) {
  const stamp = new Date().toISOString().replace(/[-:]|\.\d{3}/g, "");
  const escape = (value: string) => value.replace(/\\/g, "\\\\").replace(/[\r\n]+/g, "\\n").replace(/[,;]/g, "\\$&");
  const events = items.flatMap(row => {
    const dates = [["renewal", row.expires_on], ["traffic reset", row.reset_on]] as const;
    return dates.flatMap(([label, day]) => day ? ["BEGIN:VEVENT", `UID:${row.id}-${label.replace(" ", "-")}-${day}@aurora-noc`,
      `DTSTAMP:${stamp}`, `DTSTART;VALUE=DATE:${day.replace(/-/g, "")}`, `SUMMARY:${escape(`${row.name} ${label}`)}`,
      ...(label === "renewal" ? [30, 14, 7].flatMap(days => ["BEGIN:VALARM", `TRIGGER:-P${days}D`, "ACTION:DISPLAY",
        "DESCRIPTION:Renewal approaching", "END:VALARM"]) : []), "END:VEVENT"] : []);
  });
  download("aurora-renewals.ics", ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Aurora NOC//Calendar//EN",
    ...events, "END:VCALENDAR", ""].join("\r\n"), "text/calendar;charset=utf-8");
}

export default function RenewalCalendar({onClose}: { onClose: () => void }) {
  const [items, setItems] = useState<CalendarEntry[] | null>(null);
  const [draft, setDraft] = useState<CalendarEntry | null>(null);
  const [category, setCategory] = useState<CalendarCategory>("internet");
  const [archived, setArchived] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let current = true;
    fetchCalendarEntries().then(rows => { if (current) setItems(rows); })
      .catch(() => { if (current) setError("Could not load calendar entries."); });
    return () => { current = false; };
  }, []);
  const visible = (items ?? []).filter(row => row.category === category && row.archived === archived).sort((a,b) => a.expires_on.localeCompare(b.expires_on));
  async function save(row: CalendarEntry) {
    setSaving(true); setError("");
    try {
      const updated = await saveCalendarEntry(row);
      setItems(current => [...(current ?? []).filter(item => item.id !== updated.id), updated]);
      setDraft(null);
      window.dispatchEvent(new Event("aurora-calendar-change"));
    } catch (e) { setError(e instanceof Error ? e.message : "Could not save subscription."); }
    finally { setSaving(false); }
  }
  return <div className="modal-backdrop" onClick={onClose} onKeyDown={event => { if (event.key === "Escape") onClose(); }}>
    <div className="modal up-modal" onClick={event => event.stopPropagation()} role="dialog" aria-modal="true" aria-label="Calendar">
      <div className="modal-head"><h2>Calendar</h2><button autoFocus className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" size={18}/></button></div>
      <div className="modal-body noc-controls">
        <p className="hint">Track renewal dates for internet, VPNs, and internal apps.</p>
        <div className="ts-btn-row" role="group" aria-label="Calendar category">
          {(Object.keys(CALENDAR_CATEGORIES) as CalendarCategory[]).map(key =>
            <button type="button" className={`btn small ${key === category ? "primary" : "ghost"}`} key={key}
              aria-pressed={key === category} disabled={saving} onClick={() => {setCategory(key); setDraft(null); setError("");}}>
              {CALENDAR_CATEGORIES[key]}
            </button>)}
        </div>
        <div className="ts-btn-row">
          <button className="btn small primary" disabled={!items || saving} onClick={() => setDraft({...blank, category, provider: category === "internet" ? "TCI" : ""})}>Add entry</button>
          <button className="btn small ghost" disabled={!items?.some(row => !row.archived)} onClick={() => exportCalendar((items ?? []).filter(row => !row.archived))}>Export calendar</button>
          <label><input type="checkbox" checked={archived} onChange={event => setArchived(event.target.checked)}/> Show archived</label>
        </div>
        {error && <p className="form-problem" role="alert">{error}</p>}
        {draft && <form className="noc-controls" onSubmit={event => {event.preventDefault(); void save(draft);}}>
          {category === "internet" ? <label className="field">Provider<select className="select" value={draft.provider} onChange={e => setDraft({...draft, provider:e.target.value })}>
            {ISP_PROVIDERS.map(provider => <option key={provider}>{provider}</option>)}</select></label> : <label className="field">{category === "vpn" ? "VPN provider (optional)" : "Vendor (optional)"}
            <input maxLength={80} className="input" value={draft.provider} onChange={e => setDraft({...draft, provider:e.target.value})}/></label>}
          {draft.category === "internet" && draft.provider === "TCI" &&
            <TCIPortalImport key={draft.id}
              entryId={draft.auto_refresh && items?.some(row => row.id === draft.id && row.auto_refresh) ? draft.id : undefined}
              onApply={(remaining_gb, expires_on) => {
                setDraft(current => current && {...current, remaining_gb, expires_on, checked_on: iranDate.format(new Date())});
                void fetchCalendarEntries().then(setItems).catch(() => {});
                window.dispatchEvent(new Event("aurora-calendar-change"));
              }} />}
          {draft.provider === "TCI" && category === "internet" &&
            <label><input type="checkbox" checked={!!draft.auto_refresh}
              onChange={event => setDraft({...draft, auto_refresh: event.target.checked})}/> Refresh from TCI daily</label>}
          {draft.auto_refresh && !items?.some(row => row.id === draft.id && row.auto_refresh) &&
            <p className="hint">Save this entry first, then connect a dedicated Chrome profile using its setup button.</p>}
          <label className="field">Service name<input required maxLength={80} className="input" value={draft.name} onChange={e => setDraft({...draft, name:e.target.value})}/></label>
          <label className="field">Renewal date (Gregorian)<input required type="date" className="input" value={draft.expires_on} onChange={e => setDraft({...draft, expires_on:e.target.value})}/></label>
          {category === "internet" && <>
          <label><input type="checkbox" checked={!!draft.pinned}
            onChange={event => setDraft({...draft, pinned: event.target.checked})}/> Show traffic on dashboard</label>
          {draft.pinned && <label className="field">Plan allowance (GB, optional)<input type="number" step="any" min="0.001" className="input"
            value={draft.total_gb ?? ""} onChange={event => setDraft({...draft, total_gb: event.target.value === "" ? null : Number(event.target.value)})}/></label>}
          <label className="field">Traffic reset date (Gregorian)<input type="date" className="input" value={draft.reset_on ?? ""} onChange={e => setDraft({...draft, reset_on:e.target.value || null})}/></label>
          <label className="field">Remaining traffic (GB)<input type="number" min="0" step="any" className="input" value={draft.remaining_gb ?? ""} onChange={e => setDraft({...draft, remaining_gb:e.target.value === "" ? null : Number(e.target.value)})}/></label>
          <label className="field">Low balance threshold (GB)<input type="number" min="0" step="any" className="input" value={draft.low_gb ?? ""} onChange={e => setDraft({...draft, low_gb:e.target.value === "" ? null : Number(e.target.value)})}/></label>
          <label className="field">Balance checked on (Gregorian)<input type="date" required={draft.remaining_gb !== null} className="input" value={draft.checked_on ?? ""} onChange={e => setDraft({...draft, checked_on:e.target.value || null})}/></label>
          </>}
          <div className="ts-btn-row"><button className="btn small primary" disabled={saving}>{saving ? "Saving…" : "Save entry"}</button>
            <button type="button" className="btn small ghost" disabled={saving} onClick={() => setDraft(null)}>Cancel</button></div>
        </form>}
        {!items && !error && <p role="status">Loading calendar…</p>}
        {items && !visible.length && <p className="hint">No {archived ? "archived" : "active"} entries.</p>}
        {visible.map(row => {
          const days = (Date.parse(row.expires_on) - Date.parse(iranDate.format(new Date()))) / 86400000;
          const low = row.remaining_gb != null && row.low_gb != null && row.remaining_gb <= row.low_gb;
          const links = row.category === "internet" && (row.provider === "TCI" || row.provider === "Shatel") ? portals[row.provider] : [];
          return <section className="noc-port" key={row.id}><div>
            <h3>{row.name}{row.provider && ` · ${row.provider}`}</h3>
            <p>Renewal {formatDate(row.expires_on)} {days < 0 ? "· Expired" : days === 0 ? "· Due today" : days <= 30 ? `· Due in ${days} days` : ""}</p>
            {row.auto_refresh && <p role="status">{row.refresh_status === "current" ? "Daily TCI refresh enabled" :
              row.refresh_status === "failed" ? "Refresh failed · showing last recorded balance" :
              "TCI sign-in required · showing last recorded balance"}</p>}
            {row.reset_on && <p>Traffic reset {formatDate(row.reset_on)}</p>}
            {row.remaining_gb != null && <p>{row.remaining_gb} GB recorded {low && "· Low balance"} {row.checked_on && <>· Checked {formatDate(row.checked_on)}</>}</p>}
            <div className="ts-btn-row">
              {links.map(([label, url]) => <a className="btn small ghost" key={url} href={url} target="_blank" rel="noreferrer">{label}</a>)}
              <button className="btn small ghost" disabled={saving} onClick={() => setDraft({...row})}>
                {row.auto_refresh && row.refresh_status !== "current" ? "Edit / reconnect TCI" : "Edit"}
              </button>
              <button className="btn small ghost" disabled={saving} onClick={() => save({...row, archived: !row.archived})}>{row.archived ? "Restore" : "Archive"}</button>
            </div>
          </div></section>;
        })}
      </div>
    </div>
  </div>;
}
