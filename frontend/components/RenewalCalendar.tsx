"use client";

import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { CALENDAR_CATEGORIES, fetchCalendarEntries, ISP_PROVIDERS, pinCalendarEntry, saveCalendarEntry, type CalendarCategory, type CalendarEntry } from "@/lib/api";
import Icon from "@/components/Icon";
import { download } from "@/lib/topology";
import TCIPortalImport from "@/components/TCIPortalImport";

const blank: CalendarEntry = { id: "", category: "internet", name: "", provider: "TCI", expires_on: "", reset_on: null,
  remaining_gb: null, low_gb: null, checked_on: null, archived: false };
const portals = {
  TCI: [["TCI fiber portal", "https://myftth.tci.ir/service/"], ["Mokhaberat-e Man", "https://my.tci.ir/"], ["TCI ADSL portal", "https://adsl.tci.ir/"]],
  Shatel: [["MyShatel", "https://my.shatel.ir/"]],
} as const;
const persian = new Intl.DateTimeFormat("fa-IR-u-ca-persian", {dateStyle: "medium", timeZone: "UTC"});
const gregorian = new Intl.DateTimeFormat(undefined, {dateStyle: "medium", timeZone: "UTC"});
const iranDate = new Intl.DateTimeFormat("en-CA", {year:"numeric", month:"2-digit", day:"2-digit", timeZone:"Asia/Tehran"});
const categoryIcons = { internet: "wifi", vpn: "shield", internal: "grid" } as const;
const categoryDetails = { internet: "Plans and traffic balances", vpn: "VPN providers and renewals", internal: "App licenses and renewals" };

function formatDate(value: string) {
  if (!value) return "—";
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

export default function RenewalCalendar() {
  const [items, setItems] = useState<CalendarEntry[] | null>(null);
  const [draft, setDraft] = useState<CalendarEntry | null>(null);
  const [category, setCategory] = useState<CalendarCategory>("internet");
  const [archived, setArchived] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const dialog = useRef<HTMLDialogElement>(null);
  const nameInput = useRef<HTMLInputElement>(null);
  const addButton = useRef<HTMLButtonElement>(null);
  const opener = useRef<HTMLButtonElement | null>(null);
  const editing = draft !== null;
  useLayoutEffect(() => {
    const element = dialog.current;
    if (!editing || !element) return;
    element.showModal();
    nameInput.current?.focus({preventScroll: true});
    return () => element.close();
  }, [editing]);
  useEffect(() => {
    let current = true;
    const editId = new URLSearchParams(window.location.search).get("edit");
    fetchCalendarEntries().then(rows => {
      if (!current) return;
      setItems(rows);
      const entry = editId && rows.find(row => row.id === editId);
      if (entry) {
        setCategory(entry.category);
        setArchived(entry.archived);
        setDraft(entry);
      }
    })
      .catch(() => { if (current) setError("Could not load calendar entries."); });
    return () => { current = false; };
  }, []);
  const visible = (items ?? []).filter(row => row.category === category && !!row.archived === archived)
    .sort((a,b) => (a.expires_on || "").localeCompare(b.expires_on || ""));
  const today = iranDate.format(new Date());
  const active = (items ?? []).filter(row => !row.archived);
  const upcoming = active.filter(row => row.expires_on >= today)
    .sort((a,b) => a.expires_on.localeCompare(b.expires_on)).slice(0, 4);

  function closeEditor() {
    dialog.current?.close();
    const button = opener.current;
    requestAnimationFrame(() => (button?.isConnected ? button : addButton.current)?.focus({preventScroll: true}));
    opener.current = null;
    setDraft(null);
    setError("");
  }

  function edit(row: CalendarEntry, trigger: HTMLButtonElement) {
    opener.current = trigger;
    setError("");
    setCategory(row.category);
    setArchived(!!row.archived);
    setDraft({...row});
  }

  async function update(action: () => Promise<CalendarEntry>, closeDraft: boolean) {
    setSaving(true); setError("");
    try {
      const updated = await action();
      setItems(current => [...(current ?? []).filter(item => item.id !== updated.id), updated]);
      if (closeDraft && draft) closeEditor();
      else setDraft(current => current?.id === updated.id ? {...current, pinned: updated.pinned} : current);
      window.dispatchEvent(new Event("aurora-calendar-change"));
    } catch (e) { setError(e instanceof Error ? e.message : "Could not save subscription."); }
    finally { setSaving(false); }
  }
  return <div className="calendar-workspace">
        <div className="calendar-category-grid" role="group" aria-label="Subscription type">
          {(Object.keys(CALENDAR_CATEGORIES) as CalendarCategory[]).map(key =>
            <button type="button" className="panel calendar-category" key={key}
              aria-pressed={key === category} disabled={saving} onClick={() => {setCategory(key); setArchived(false); setError("");}}>
              <span className="calendar-category-top"><span className="p-ico"><Icon name={categoryIcons[key]} size={18}/></span>
                <span className="calendar-count">{items ? active.filter(row => row.category === key).length : "—"}</span>
              </span>
              <strong>{CALENDAR_CATEGORIES[key]}</strong>
              <span className="hint">{categoryDetails[key]}</span>
            </button>)}
        </div>
        <div className="calendar-content">
        <section className="calendar-subscriptions" aria-labelledby="calendar-subscriptions">
          <div className="calendar-toolbar">
            <h2 id="calendar-subscriptions">{CALENDAR_CATEGORIES[category]}</h2>
            <button ref={addButton} className="btn small primary" disabled={!items || saving} onClick={event => {
            opener.current = event.currentTarget;
            setArchived(false); setError(""); setDraft({...blank, category, provider: category === "internet" ? "TCI" : ""});
          }}><Icon name="plus" size={14}/>Add subscription</button>
        </div>
        <div className="calendar-toolbar">
          <div className="seg" role="group" aria-label="Subscription status">
            <button type="button" className={!archived ? "active" : ""} aria-pressed={!archived}
              disabled={saving} onClick={() => {setArchived(false); setError("");}}>Active</button>
            <button type="button" className={archived ? "active" : ""} aria-pressed={archived}
              disabled={saving} onClick={() => {setArchived(true); setError("");}}>Archived</button>
          </div>
        </div>
        {!draft && error && <p className="form-problem" role="alert">{error}</p>}
        {draft && <dialog className="calendar-dialog" ref={dialog} aria-labelledby="calendar-editor-title"
          onCancel={event => { event.preventDefault(); if (!saving) closeEditor(); }}>
          <header className="modal-head">
            <div><h2 id="calendar-editor-title">{draft.id ? "Edit subscription" : "Add subscription"}</h2>
              <p className="mh-sub">{CALENDAR_CATEGORIES[draft.category]}</p></div>
            <button className="icon-btn" type="button" aria-label="Close subscription editor" disabled={saving} onClick={closeEditor}><Icon name="x" size={18}/></button>
          </header>
          <form className="calendar-edit" onSubmit={event => {event.preventDefault(); void update(() => saveCalendarEntry(draft), true);}}>
          <div className="calendar-form-grid">
          <label className="field">{category === "internal" ? "App or license name" : "Service name"}<input ref={nameInput} required maxLength={80} className="input" value={draft.name} onChange={e => setDraft({...draft, name:e.target.value})}/></label>
          {category === "internet" ? <label className="field">Provider<select className="select" value={draft.provider} onChange={e => setDraft({
            ...draft, provider: e.target.value, auto_refresh: e.target.value === "TCI" && draft.auto_refresh,
          })}>
            {ISP_PROVIDERS.map(provider => <option key={provider}>{provider}</option>)}</select></label> : <label className="field">{category === "vpn" ? "VPN provider (optional)" : "Vendor (optional)"}
            <input maxLength={80} className="input" value={draft.provider} onChange={e => setDraft({...draft, provider:e.target.value})}/></label>}
          <label className="field">Start date (optional)<input type="date" className="input" value={draft.starts_on ?? ""}
            onChange={e => setDraft({...draft, starts_on: e.target.value || null})}/></label>
          <label className="field">Renewal date (Gregorian)<input required type="date" min={draft.starts_on || undefined} className="input" value={draft.expires_on} onChange={e => setDraft({...draft, expires_on:e.target.value})}/></label>
          {category === "internet" && <>
          <label className="field">Plan allowance (GB, optional)<input type="number" step="any" min="0.001" className="input"
            value={draft.total_gb ?? ""} onChange={event => setDraft({...draft, total_gb: event.target.value === "" ? null : Number(event.target.value)})}/>
            <span className="hint">The dashboard ring shows the share of this allowance you have left.</span>
          </label>
          <label className="field">Traffic reset date (Gregorian)<input type="date" className="input" value={draft.reset_on ?? ""} onChange={e => setDraft({...draft, reset_on:e.target.value || null})}/></label>
          <label className="field">Remaining traffic (GB)<input type="number" min="0" step="any" className="input" value={draft.remaining_gb ?? ""} onChange={e => setDraft({...draft, remaining_gb:e.target.value === "" ? null : Number(e.target.value)})}/></label>
          <label className="field">Low balance threshold (GB)<input type="number" min="0" step="any" className="input" value={draft.low_gb ?? ""} onChange={e => setDraft({...draft, low_gb:e.target.value === "" ? null : Number(e.target.value)})}/></label>
          <label className="field">Balance checked on (Gregorian)<input type="date" required={draft.remaining_gb !== null} className="input" value={draft.checked_on ?? ""} onChange={e => setDraft({...draft, checked_on:e.target.value || null})}/></label>
          </>}
          </div>
          <label className="field">Notes (optional)<textarea className="input" rows={3} maxLength={1000} value={draft.notes ?? ""}
            onChange={e => setDraft({...draft, notes: e.target.value})}/></label>
          <label><input type="checkbox" checked={!!draft.pinned}
            onChange={event => setDraft({...draft, pinned: event.target.checked})}/> Show on dashboard</label>
          {draft.category === "internet" && draft.provider === "TCI" &&
            <details className="calendar-tci" open={draft.auto_refresh || undefined}>
              <summary>TCI portal and daily refresh</summary>
              <TCIPortalImport key={draft.id}
                entryId={draft.auto_refresh && items?.some(row => row.id === draft.id && row.auto_refresh) ? draft.id : undefined}
                onApply={(remaining_gb, expires_on) => {
                  setDraft(current => current && {...current, remaining_gb, expires_on, checked_on: iranDate.format(new Date())});
                  void fetchCalendarEntries().then(setItems).catch(() => {});
                  window.dispatchEvent(new Event("aurora-calendar-change"));
                }}/>
              <label><input type="checkbox" checked={!!draft.auto_refresh}
                onChange={event => setDraft({...draft, auto_refresh: event.target.checked})}/> Refresh from TCI daily</label>
              {draft.auto_refresh && !items?.some(row => row.id === draft.id && row.auto_refresh) &&
                <p className="hint">Save this entry first, then connect a dedicated Chrome profile using its setup button.</p>}
            </details>}
          {error && <p className="form-problem" role="alert">{error}</p>}
          <div className="ts-btn-row"><button className="btn small primary" disabled={saving}>{saving ? "Saving…" : "Save entry"}</button>
            <button type="button" className="btn small ghost" disabled={saving} onClick={closeEditor}>Cancel</button></div>
        </form></dialog>}
        {!items && !error && <p role="status">Loading calendar…</p>}
        {items && !visible.length && <div className="panel calendar-empty">
          <span className="p-ico"><Icon name={categoryIcons[category]} size={18}/></span>
          <p>No {archived ? "archived" : "active"} subscriptions in this category.</p>
        </div>}
        <div className="calendar-entry-list">
        {visible.map(row => {
          const days = (Date.parse(row.expires_on) - Date.parse(today)) / 86400000;
          const low = row.remaining_gb != null && row.low_gb != null && row.remaining_gb <= row.low_gb;
          const links = row.category === "internet" && (row.provider === "TCI" || row.provider === "Shatel") ? portals[row.provider] : [];
          return <article className="panel calendar-entry" key={row.id}>
            <header><div><h3>{row.name}</h3>{row.provider && <p className="hint">{row.provider}</p>}</div>
              <div className="calendar-entry-tools">
                {!row.archived && Number.isFinite(days) && days <= 30 &&
                  <span className={`badge ${days < 0 ? "down" : "paused"}`}>{days < 0 ? "Expired" : days === 0 ? "Due today" : `Due in ${days} days`}</span>}
                <button type="button" className="btn small ghost" disabled={saving}
                  aria-label={`${row.archived ? "Restore" : "Archive"} ${row.name}`}
                  onClick={() => update(() => saveCalendarEntry({...row, archived: !row.archived}), true)}>
                  <Icon name={row.archived ? "undo" : "box"} size={14}/>{row.archived ? "Restore" : "Archive"}
                </button>
              </div>
            </header>
            <p className="calendar-entry-date"><Icon name="clock" size={15}/>Renewal {formatDate(row.expires_on)}</p>
            {row.starts_on && <p>Starts {formatDate(row.starts_on)}</p>}
            {row.notes && <p className="calendar-notes">{row.notes}</p>}
            {row.auto_refresh && <p role="status">{row.refresh_status === "current" ? "Daily TCI refresh enabled" :
              row.refresh_status === "failed" ? "Refresh failed · showing last recorded balance" :
              "TCI sign-in required · showing last recorded balance"}</p>}
            {row.reset_on && <p>Traffic reset {formatDate(row.reset_on)}</p>}
            {row.remaining_gb != null && <p>{row.remaining_gb} GB recorded {low && "· Low balance"} {row.checked_on && <>· Checked {formatDate(row.checked_on)}</>}</p>}
            <div className="ts-btn-row">
              <button className="btn small ghost" disabled={saving} onClick={event => edit(row, event.currentTarget)}>
                {row.auto_refresh && row.refresh_status !== "current" ? "Edit / reconnect TCI" : "Edit"}
              </button>
              {!row.archived && <button className={`btn small ${row.pinned ? "ghost" : "primary"}`} disabled={saving}
                onClick={() => update(() => pinCalendarEntry(row.id, !row.pinned), false)}>
                <Icon name="grid" size={14}/>{row.pinned ? "Remove from dashboard" : "Add to dashboard"}
              </button>}
            </div>
            {links.length > 0 && <details className="calendar-portals"><summary>Provider portals</summary>
              <div className="ts-btn-row">{links.map(([label, url]) => <a className="btn small ghost" key={url} href={url} target="_blank" rel="noreferrer">{label}</a>)}</div>
            </details>}
          </article>;
        })}
        </div>
        </section>
        <aside className="panel calendar-upcoming" aria-labelledby="calendar-upcoming">
          <h2 id="calendar-upcoming">Upcoming renewals</h2>
          {upcoming.length ? <ul>{upcoming.map(row => <li key={row.id}>
            <button type="button" disabled={saving} onClick={event => edit(row, event.currentTarget)}>
              <span className="p-ico"><Icon name={categoryIcons[row.category]} size={16}/></span>
              <span><strong>{row.name}</strong><small>{gregorian.format(new Date(row.expires_on))}</small></span>
              <Icon name="arrow-right" size={14}/>
            </button>
          </li>)}</ul> : <p className="hint">{items ? "No upcoming renewals." : "Loading renewals…"}</p>}
          <button className="btn small ghost" disabled={!active.length} onClick={() => exportCalendar(active)}>
            <Icon name="download" size={14}/>Export calendar
          </button>
        </aside>
        </div>
  </div>;
}
