"use client";

import { useEffect, useState } from "react";
import { snmpQuery, type SnmpQueryResult, type Target } from "@/lib/api";
import Icon from "@/components/Icon";
import type { Notify } from "@/components/Toast";

const QUICK: { label: string; oid: string; mode: "get" | "walk" }[] = [
  { label: "sysDescr", oid: "1.3.6.1.2.1.1.1.0", mode: "get" },
  { label: "sysName", oid: "1.3.6.1.2.1.1.5.0", mode: "get" },
  { label: "sysUpTime", oid: "1.3.6.1.2.1.1.3.0", mode: "get" },
  { label: "Interfaces", oid: "1.3.6.1.2.1.2.2.1.2", mode: "walk" },
  { label: "Port state", oid: "1.3.6.1.2.1.2.2.1.8", mode: "walk" },
  { label: "In counters", oid: "1.3.6.1.2.1.2.2.1.10", mode: "walk" },
  { label: "Out counters", oid: "1.3.6.1.2.1.2.2.1.16", mode: "walk" },
  { label: "Port speed", oid: "1.3.6.1.2.1.2.2.1.5", mode: "walk" },
  { label: "IP addresses", oid: "1.3.6.1.2.1.4.20.1.1", mode: "walk" },
  { label: "CPU load", oid: "1.3.6.1.2.1.25.3.3.1.2", mode: "walk" },
  { label: "MikroTik", oid: "1.3.6.1.4.1.14988.1", mode: "walk" },
];

const ROW_LIMITS = [50, 200, 500];

/** net-snmp's own output shape, so a result can be pasted straight into a ticket. */
const asText = (r: SnmpQueryResult) => r.rows.map((x) => `${x.oid} = ${x.type}: ${x.value}`).join("\n");

/** The Clipboard API is absent on plain-HTTP LAN origins and can stall on a
 *  suppressed permission prompt, so fall back to a selection-based copy. */
async function copyText(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await Promise.race([
        navigator.clipboard.writeText(text),
        new Promise((_, reject) => setTimeout(() => reject(new Error("clipboard timeout")), 1200)),
      ]);
      return true;
    } catch { /* fall through */ }
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "-1000px";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { ok = false; }
  document.body.removeChild(ta);
  return ok;
}

export default function SnmpExplorer({ target, notify }: { target: Target; notify: Notify }) {
  const [open, setOpen] = useState(false);
  const [oid, setOid] = useState("1.3.6.1.2.1.1.1.0");
  const [mode, setMode] = useState<"get" | "walk">("get");
  const [maxRows, setMaxRows] = useState(200);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SnmpQueryResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => { setResult(null); setError(null); }, [target.name]);

  const run = async (nextOid?: string, nextMode?: "get" | "walk") => {
    const useOid = (nextOid ?? oid).trim();
    const useMode = nextMode ?? mode;
    if (!useOid) { setError("Enter an OID, e.g. 1.3.6.1.2.1.1.1.0"); return; }
    if (nextOid != null) setOid(nextOid);
    if (nextMode != null) setMode(nextMode);
    setBusy(true); setError(null);
    try {
      const r = await snmpQuery(target.name, useOid, useMode, useMode === "walk" ? maxRows : undefined);
      setResult(r);
    } catch (e) {
      setResult(null);
      setError(e instanceof Error ? e.message : "The query could not be sent");
    } finally { setBusy(false); }
  };

  const copy = async (text: string, label: string) => {
    if (await copyText(text)) notify(`Copied ${label}`, "success");
    else notify("Clipboard unavailable — select the text and copy manually", "error");
  };

  const rows = result?.rows ?? [];
  const failed = result != null && !result.ok;

  return (
    <div className={`sx ${open ? "open" : ""}`}>
      <button className="sx-toggle" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
        <span className="sx-ico"><Icon name="braces" size={15} /></span>
        <span className="sx-title">OID explorer</span>
        <span className="sx-sub">read-only GET / walk · typed values</span>
        {rows.length > 0 && !failed && <span className="sx-count">{rows.length}</span>}
        <span className="sx-caret"><Icon name="chevron-down" size={16} /></span>
      </button>

      {open && (
        <div className="sx-body">
          <div className="sx-quick">
            {QUICK.map((q) => (
              <button key={q.label} className={`sx-chip ${oid === q.oid && mode === q.mode ? "on" : ""}`}
                disabled={busy} onClick={() => run(q.oid, q.mode)} title={`${q.oid} · ${q.mode}`}>
                {q.label}
              </button>
            ))}
          </div>

          <div className="sx-controls">
            <label className="sx-oid">
              <Icon name="hash" size={15} />
              <input
                value={oid} onChange={(e) => setOid(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter") run(); }}
                placeholder="1.3.6.1.2.1.1.1.0 or iso.3.6.1.2.1.1.1.0"
                aria-label="OID to query" spellCheck={false} autoComplete="off"
              />
            </label>
            <div className="sx-mode" role="group" aria-label="Query mode">
              <button className={mode === "get" ? "on" : ""} onClick={() => setMode("get")} title="One exact instance">GET</button>
              <button className={mode === "walk" ? "on" : ""} onClick={() => setMode("walk")} title="Every row under this subtree">Walk</button>
            </div>
            {mode === "walk" && (
              <div className="select-wrap sx-limit">
                <select value={maxRows} onChange={(e) => setMaxRows(Number(e.target.value))} aria-label="Maximum rows">
                  {ROW_LIMITS.map((n) => <option key={n} value={n}>{n} rows</option>)}
                </select>
                <span className="chev"><Icon name="chevron-down" size={16} /></span>
              </div>
            )}
            <button className="btn small" disabled={busy || !oid.trim()} onClick={() => run()}>
              <Icon name={busy ? "refresh" : "play"} size={15} />{busy ? "Querying…" : "Run"}
            </button>
          </div>

          <p className="sx-note">
            <Icon name="shield-check" size={13} />
            Queries run against {target.address} as {target.protocol ?? "v2c"} using the stored credentials.
            GET and GETNEXT only — this tool never sends a SET.
          </p>

          {error && (
            <div className="sx-error">
              <Icon name="alert-triangle" size={16} />
              <div><strong>Query failed</strong><span>{error}</span></div>
            </div>
          )}

          {failed && result && (
            <div className="sx-error">
              <Icon name="alert-triangle" size={16} />
              <div>
                <strong><span className="err-kind">{result.error_kind ?? "error"}</span>{result.error}</strong>
                {result.hint && <span>{result.hint}</span>}
              </div>
            </div>
          )}

          {result?.ok && (
            <>
              <div className="sx-meta">
                <span><Icon name="check-circle" size={13} />{rows.length} row{rows.length === 1 ? "" : "s"}</span>
                <span><Icon name="clock" size={13} />{result.elapsed_ms?.toFixed(0) ?? "—"} ms</span>
                <span className="sx-base" title={result.oid}>{result.mode === "walk" ? "subtree" : "instance"} {result.oid}</span>
                {rows.length > 0 && (
                  <button className="btn small ghost sx-copy" onClick={() => copy(asText(result), `${rows.length} rows`)}>
                    <Icon name="save" size={14} />Copy all
                  </button>
                )}
              </div>

              {result.truncated && (
                <p className="sx-trunc">
                  <Icon name="alert-triangle" size={13} />
                  Stopped at {rows.length} rows — the subtree continues. Raise the row limit or walk a narrower OID.
                </p>
              )}

              {rows.length === 0 ? (
                <div className="empty sx-empty">
                  <span className="e-ico"><Icon name="search" size={20} /></span>
                  The agent returned nothing under this OID.
                </div>
              ) : (
                <div className="sx-scroll">
                  <table className="sx-table">
                    <thead>
                      <tr><th>OID</th><th>Type</th><th>Value</th><th aria-label="Actions" /></tr>
                    </thead>
                    <tbody>
                      {rows.map((r) => (
                        <tr key={r.oid}>
                          <td className="sx-c-oid">
                            <button className="sx-oidlink" onClick={() => setOid(r.oid)} title="Use this OID">{r.oid}</button>
                          </td>
                          <td className="sx-c-type"><span className={`sx-type t-${r.type.toLowerCase()}`}>{r.type}</span></td>
                          <td className="sx-c-val" title={r.value}>{r.value}</td>
                          <td className="sx-c-act">
                            <button className="icon-btn" onClick={() => copy(`${r.oid} = ${r.type}: ${r.value}`, r.oid)}
                              aria-label={`Copy ${r.oid}`} title="Copy as OID = TYPE: value">
                              <Icon name="save" size={14} />
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}

          {!result && !error && (
            <div className="empty sx-empty">
              <span className="e-ico"><Icon name="braces" size={20} /></span>
              Pick a quick OID or type your own, then Run. Values come back typed, exactly as <code>snmpwalk</code> prints them.
            </div>
          )}
        </div>
      )}
    </div>
  );
}