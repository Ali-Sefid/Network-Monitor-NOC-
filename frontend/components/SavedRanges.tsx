"use client";

import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import Icon from "@/components/Icon";
import type { Notify } from "@/components/Toast";
import { fetchSavedRanges, saveSavedRanges, type SavedRange } from "@/lib/api";
import { addresses, cidrProblem, MAX_HOSTS, parseCidr } from "@/lib/cidr";

const MAX_RANGES = 24;
const MAX_LABEL = 40;

export default function SavedRanges({
  current, disabled, onSelect, notify,
}: { current: string; disabled: boolean; onSelect: (cidr: string) => void; notify: Notify }) {
  const [ranges, setRanges] = useState<SavedRange[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [draftLabel, setDraftLabel] = useState("");
  const [draftCidr, setDraftCidr] = useState("");
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [dragId, setDragId] = useState<string | null>(null);
  const [overId, setOverId] = useState<string | null>(null);
  const [focusLabel, setFocusLabel] = useState(false);
  const labelRef = useRef<HTMLInputElement>(null);
  const cidrRef = useRef<HTMLInputElement>(null);
  const rangesRef = useRef<SavedRange[]>([]);
  const revRef = useRef(0);
  const queueRef = useRef<Promise<unknown>>(Promise.resolve());

  useEffect(() => { rangesRef.current = ranges; }, [ranges]);

  const load = useCallback(async () => {
    try {
      const d = await fetchSavedRanges();
      setRanges(d.ranges);
      revRef.current = d.rev;
      setLoadError(null);
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : "Cannot reach the discovery API");
    } finally {
      setLoaded(true);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  useEffect(() => {
    if (!adding && !editing) return;
    if (focusLabel) labelRef.current?.focus();
    else { cidrRef.current?.focus(); cidrRef.current?.select(); }
  }, [adding, editing, focusLabel]);

  // Saves are queued so a burst of edits cannot conflict with itself, and each
  // one carries the revision it was based on so another operator's list wins
  // instead of being silently overwritten.
  const persist = useCallback((next: SavedRange[], previous: SavedRange[]): Promise<boolean> => {
    const run = async (): Promise<boolean> => {
      setSaving(true);
      try {
        const d = await saveSavedRanges(
          next.map(({ id, label, cidr }) => ({ id: id.startsWith("tmp-") ? undefined : id, label, cidr })),
          revRef.current);
        setRanges(d.ranges);
        revRef.current = d.rev;
        return true;
      } catch (e) {
        setRanges(previous);
        notify(e instanceof Error ? e.message : "Could not save the range list", "error");
        await load();
        return false;
      } finally {
        setSaving(false);
      }
    };
    const queued = queueRef.current.then(run, run);
    queueRef.current = queued.catch(() => undefined);
    return queued;
  }, [load, notify]);

  const currentInfo = useMemo(() => parseCidr(current), [current]);
  const activeCidr = currentInfo?.network ?? current.trim();
  const currentSaved = !!currentInfo && ranges.some((r) => r.cidr === currentInfo.network);

  const openAdd = (cidr = "") => {
    setEditing(null);
    setAdding(true);
    setDraftLabel("");
    setDraftCidr(cidr);
    setSubmitError(null);
    setFocusLabel(!!cidr);
  };

  const openEdit = (r: SavedRange) => {
    setAdding(false);
    setEditing(r.id);
    setDraftLabel(r.label);
    setDraftCidr(r.cidr);
    setSubmitError(null);
    setFocusLabel(false);
  };

  const closeEditor = () => { setAdding(false); setEditing(null); setSubmitError(null); };

  const draftInfo = useMemo(() => parseCidr(draftCidr), [draftCidr]);
  const problem = draftCidr.trim() ? cidrProblem(draftCidr) : null;
  const duplicate = useMemo(
    () => (draftInfo ? ranges.find((r) => r.cidr === draftInfo.network && r.id !== editing) ?? null : null),
    [draftInfo, ranges, editing]);
  const full = adding && ranges.length >= MAX_RANGES;
  const message = problem
    ?? (duplicate ? `${duplicate.cidr} is already saved${duplicate.label ? ` as “${duplicate.label}”` : ""}` : null)
    ?? (full ? `You can save up to ${MAX_RANGES} ranges — remove one first` : null)
    ?? submitError;
  const canSave = !saving && !message && !!draftInfo && !!draftCidr.trim();

  const submit = async () => {
    const info = parseCidr(draftCidr);
    if (!info) { setSubmitError(cidrProblem(draftCidr)); return; }
    if (duplicate) { setSubmitError(`${duplicate.cidr} is already saved`); return; }
    if (full) { setSubmitError(`You can save up to ${MAX_RANGES} ranges`); return; }
    const label = draftLabel.trim().slice(0, MAX_LABEL);
    const previous = ranges;
    const wasActive = !!editing && previous.find((r) => r.id === editing)?.cidr === activeCidr;
    const next = editing
      ? previous.map((r) => (r.id === editing
        ? { ...r, label, cidr: info.network, hosts: info.hosts, private: info.private } : r))
      : [...previous, { id: `tmp-${Date.now()}`, label, cidr: info.network, hosts: info.hosts, private: info.private }];
    setRanges(next);
    const wasEdit = !!editing;
    closeEditor();
    if (!await persist(next, previous)) return;
    if (!disabled && (!wasEdit || wasActive)) onSelect(info.network);
    notify(`${wasEdit ? "Updated" : "Saved"} “${label || info.network}”`, "success");
  };

  // Re-insert only what is still missing, so edits made after the delete survive.
  const restore = async (snapshot: SavedRange[]) => {
    const now = rangesRef.current;
    const missing = snapshot.filter((s) => !now.some((n) => n.id === s.id));
    if (!missing.length) return;
    const next = [...now];
    snapshot.forEach((s, i) => {
      if (missing.some((m) => m.id === s.id)) next.splice(Math.min(i, next.length), 0, s);
    });
    setRanges(next);
    if (await persist(next, now)) notify("Range restored", "success");
  };

  const remove = async (r: SavedRange) => {
    const previous = ranges;
    const next = previous.filter((x) => x.id !== r.id);
    setRanges(next);
    if (editing === r.id) closeEditor();
    if (!await persist(next, previous)) return;
    notify(`Removed “${r.label || r.cidr}”`, "info", {
      label: "Undo",
      onClick: () => { void restore(previous); },
    });
  };

  const move = async (id: string, to: number) => {
    if (saving) return;
    const previous = rangesRef.current;
    const from = previous.findIndex((r) => r.id === id);
    if (from < 0 || to < 0 || to >= previous.length || from === to) return;
    const next = [...previous];
    const [item] = next.splice(from, 1);
    next.splice(to, 0, item);
    setRanges(next);
    await persist(next, previous);
  };

  const editorKeys = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") {
      e.preventDefault(); e.stopPropagation();
      if (canSave) void submit();
    } else if (e.key === "Escape") {
      e.preventDefault(); e.stopPropagation();
      closeEditor();
    }
  };

  const chipKeys = (e: KeyboardEvent<HTMLButtonElement>, id: string, index: number) => {
    if (!e.altKey) return;
    if (e.key === "ArrowLeft") { e.preventDefault(); void move(id, index - 1); }
    if (e.key === "ArrowRight") { e.preventDefault(); void move(id, index + 1); }
  };

  const editorOpen = adding || !!editing;

  return (
    <div className="dis-ranges">
      <div className="dis-ranges-head">
        <span className="dis-ranges-title">
          <Icon name="layers" size={13} />Saved ranges
          <span className="dis-ranges-count">{ranges.length}</span>
        </span>
        <div className="dis-ranges-tools">
          <button className="chip" onClick={() => openAdd(currentInfo?.network ?? "")}
            disabled={!currentInfo || currentSaved || full || editorOpen}
            title={!currentInfo ? "Type a valid CIDR or range above to save it"
              : currentSaved ? "This range is already saved" : "Save the range typed above"}>
            <Icon name="save" size={13} />Save current
          </button>
          <button className="chip" onClick={() => openAdd()} disabled={full || editorOpen}>
            <Icon name="plus" size={13} />Add range
          </button>
        </div>
      </div>

      {loadError && (
        <div className="dis-range-loaderr">
          <Icon name="alert-triangle" size={14} />
          <span>{loadError}</span>
          <button className="chip" onClick={() => { setLoaded(false); void load(); }}>
            <Icon name="refresh" size={12} />Retry
          </button>
        </div>
      )}

      <div className="dis-range-list" role="list" aria-label="Saved ranges">
        {ranges.map((r, i) => (
          <div
            key={r.id}
            role="listitem"
            className={[
              "dis-range",
              r.cidr === activeCidr ? "active" : "",
              dragId === r.id ? "dragging" : "",
              overId === r.id ? "drop-target" : "",
              editing === r.id ? "editing" : "",
            ].filter(Boolean).join(" ")}
            draggable={!saving}
            onDragStart={(e) => {
              setDragId(r.id);
              e.dataTransfer.effectAllowed = "move";
              e.dataTransfer.setData("text/plain", r.id);
            }}
            onDragEnd={() => { setDragId(null); setOverId(null); }}
            onDragOver={(e) => {
              if (!dragId || dragId === r.id) return;
              e.preventDefault();
              e.dataTransfer.dropEffect = "move";
              setOverId(r.id);
            }}
            onDragLeave={() => setOverId((v) => (v === r.id ? null : v))}
            onDrop={(e) => {
              e.preventDefault();
              const id = dragId || e.dataTransfer.getData("text/plain");
              setDragId(null); setOverId(null);
              if (id) void move(id, i);
            }}
          >
            <button
              className="dis-range-pick"
              onClick={() => onSelect(r.cidr)}
              disabled={disabled}
              aria-pressed={r.cidr === activeCidr}
              title={disabled ? "A sweep is running — cancel it to switch ranges"
                : `Use ${r.cidr} · ${addresses(r.hosts)} · drag or Alt+←/→ to reorder`}
              onKeyDown={(e) => chipKeys(e, r.id, i)}
            >
              <span className="dis-range-grip" aria-hidden="true"><Icon name="move" size={11} /></span>
              <span className="dis-range-text">
                {r.label && <span className="dis-range-label">{r.label}</span>}
                <span className="dis-range-cidr">{r.cidr}</span>
              </span>
              <span className="dis-range-hosts" title={`${addresses(r.hosts)} a sweep would probe`}>{r.hosts}</span>
              {!r.private && <span className="dis-range-pub" title="Public range — a sweep needs the authorization opt-in">pub</span>}
            </button>
            <span className="dis-range-acts">
              <button className="dis-range-act" onClick={() => openEdit(r)} disabled={saving}
                aria-label={`Edit ${r.label || r.cidr}`} title="Edit name or CIDR">
                <Icon name="pencil" size={12} />
              </button>
              <button className="dis-range-act danger" onClick={() => void remove(r)} disabled={saving}
                aria-label={`Delete ${r.label || r.cidr}`} title="Delete range">
                <Icon name="trash" size={12} />
              </button>
            </span>
          </div>
        ))}
        {!loaded && !loadError && <span className="dis-range-skeleton" aria-hidden="true" />}
        {loaded && !ranges.length && !editorOpen && (
          <span className="dis-range-empty"><Icon name="info" size={13} />No saved ranges yet — add the subnets you sweep.</span>
        )}
      </div>

      {editorOpen && (
        <div className="dis-range-editor" role="group" aria-label={editing ? "Edit saved range" : "Add a saved range"}>
          <div className="dis-range-editor-head">
            <Icon name={editing ? "pencil" : "plus"} size={13} />
            <span>{editing ? "Edit range" : "Add a range"}</span>
            <button className="icon-btn dis-range-close" onClick={closeEditor} aria-label="Cancel editing">
              <Icon name="x" size={14} />
            </button>
          </div>
          <div className="dis-range-fields">
            <div className="field">
              <label htmlFor="rng-label">Name <span className="dis-range-opt">optional</span></label>
              <input id="rng-label" ref={labelRef} className="input" value={draftLabel} maxLength={MAX_LABEL}
                placeholder="Office LAN" spellCheck={false} autoComplete="off"
                onChange={(e) => { setDraftLabel(e.target.value); setSubmitError(null); }} onKeyDown={editorKeys} />
            </div>
            <div className="field">
              <label htmlFor="rng-cidr">CIDR or range</label>
              <input id="rng-cidr" ref={cidrRef} className="input mono" value={draftCidr}
                placeholder="192.168.200.0/24 or 192.168.200.1-10" spellCheck={false} autoComplete="off"
                aria-invalid={!!message} aria-describedby="rng-msg"
                onChange={(e) => { setDraftCidr(e.target.value); setSubmitError(null); }} onKeyDown={editorKeys} />
            </div>
          </div>
          <div className="dis-range-editor-foot">
            <span id="rng-msg" className={`dis-range-msg ${message ? "bad" : draftInfo ? "ok" : ""}`}
              role={message ? "alert" : undefined}>
              <Icon name={message ? "alert-triangle" : draftInfo ? "check-circle" : "info"} size={13} />
              {message ?? (draftInfo
                ? `${addresses(draftInfo.hosts)} · ${draftInfo.private ? "private range" : "public range — a sweep will ask for authorization"}${draftInfo.network !== draftCidr.trim() ? ` · saved as ${draftInfo.network}` : ""}`
                : `IPv4 CIDR or start–end range (max ${MAX_HOSTS} hosts). Enter saves · Esc cancels.`)}
            </span>
            <div className="dis-range-editor-actions">
              <button className="btn small ghost" onClick={closeEditor}>Cancel</button>
              <button className="btn small success" onClick={() => void submit()} disabled={!canSave}>
                <Icon name="check" size={14} />{editing ? "Save changes" : "Add range"}
              </button>
            </div>
          </div>
        </div>
      )}

      {!editorOpen && ranges.length > 0 && (
        <p className="dis-range-hint">
          <Icon name="info" size={13} />
          Click a range to sweep it · drag to reorder (or Alt+←/→) · saved on the server for every operator.
        </p>
      )}
    </div>
  );
}