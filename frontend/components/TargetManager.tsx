"use client";

import MonitoringProfiles from "./MonitoringProfiles";
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import {
  createTarget, deleteTarget, fetchSettings, inspectIloCertificate, restoreTarget, updateSettings, updateTarget,
  SNMP_AUTH_PROTOCOLS, SNMP_PRIV_PROTOCOLS, SNMP_PROTOCOLS,
  type IloCertificate, type RuntimeSettings, type SnmpAuthProtocol, type SnmpPrivProtocol, type SnmpProtocol,
  type Target, type TargetInput, type TargetType,
} from "@/lib/api";
import Icon, { TYPE_ICON } from "@/components/Icon";
import type { Notify } from "@/components/Toast";

// iLO and hypervisor devices are added from Discover, not here; they stay editable
// once they exist so credentials and the TLS pin can still be changed.
const TYPES: TargetType[] = ["ping", "http", "host", "snmp", "service"];
const BLANK: TargetInput = { name: "", type: "ping", address: "", transport: "pysnmp", protocol: "v2c" };

const PROTOCOL_HINT: Record<SnmpProtocol, string> = {
  v1: "SNMPv1 — community string, 32-bit counters. Use only for legacy devices.",
  v2c: "SNMPv2c — community string, 64-bit counters. The usual choice for a read-only poll.",
  v3: "SNMPv3 — per-user authentication and optional encryption. No community string.",
};

const AUTH_LABEL: Record<SnmpAuthProtocol, string> = {
  none: "none (noAuth)", md5: "MD5", sha: "SHA-1", sha224: "SHA-224",
  sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512",
};

const PRIV_LABEL: Record<SnmpPrivProtocol, string> = {
  none: "none (noPriv)", des: "DES", aes128: "AES-128", aes192: "AES-192", aes256: "AES-256",
};

/** Mirrors normalize_oid in app/snmp.py so a bad OID is caught before the round trip. */
function oidProblem(raw: string): string | null {
  const text = raw.trim().replace(/^\.+/, "");
  if (!text) return null;
  const body = /^iso$/i.test(text) ? "1" : /^iso\./i.test(text) ? `1.${text.slice(4)}` : text;
  if (!/^\d+(\.\d+)*$/.test(body)) return "Use the dotted numeric form, e.g. 1.3.6.1.2.1.25.3.3.1.2";
  if (body.split(".").some((p) => Number(p) > 4294967295)) return "An OID sub-identifier cannot exceed 4294967295.";
  return null;
}

function targetProblem(f: TargetInput): string | null {
  if (!f.name.trim()) return "Target name is required.";
  if (f.type !== "host" && !f.address.trim()) return "Target address is required for this type.";
  if (f.type === "service" || f.type === "snmp") {
    const port = f.port ?? (f.type === "service" ? 443 : 161);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return `${f.type === "service" ? "Service" : "SNMP"} port must be between 1 and 65535.`;
    }
  }
  return null;
}

/** Mirrors the backend rules so a bad credential is caught before the round trip. */
function iloProblem(f: TargetInput, stored?: Target): string | null {
  if (f.type !== "ilo") return null;
  const port = f.port ?? (f.transport === "snmp" ? 161 : 443);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return "iLO port must be between 1 and 65535.";
  const timeout = f.timeout ?? 5;
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 30) return "iLO timeout must be between 1 and 30 seconds.";
  const pin = (f.tls_pin ?? "").trim().toLowerCase().replace(/^sha256:/, "").replace(/[:\s]/g, "");
  if (pin && !/^[0-9a-f]{64}$/.test(pin)) return "A TLS pin must be a SHA-256 fingerprint (64 hex digits).";
  if (f.transport === "mock" || f.transport === "snmp") return null;
  if (!f.username?.trim()) return "iLO Redfish needs a username with read-only access.";
  if (!f.password && !stored?.password_set) return "iLO Redfish needs a password.";
  return null;
}

function snmpProblem(f: TargetInput, stored?: Target): string | null {
  if (f.type !== "snmp" && !(f.type === "ilo" && f.transport === "snmp")) return null;
  // The OIDs are stored (and normalized) even while the toggle is off.
  for (const [label, value] of (f.type === "snmp" ? [["CPU", f.cpu_oid], ["Memory", f.mem_oid]] as const : [])) {
    const problem = oidProblem(value ?? "");
    if (problem) return `${label} monitoring OID — ${problem}`;
  }
  if ((f.protocol ?? "v2c") !== "v3") return null;
  if (!f.v3_user?.trim()) return "SNMPv3 needs a security username.";
  const auth = f.v3_auth_protocol ?? "none";
  const priv = f.v3_priv_protocol ?? "none";
  if (priv !== "none" && auth === "none") return "SNMPv3 privacy requires authentication — pick an auth protocol first.";
  if (auth !== "none" && (f.v3_auth_key ? f.v3_auth_key.length < 8 : !stored?.v3_auth_key_set)) {
    return "The SNMPv3 authentication key must be at least 8 characters.";
  }
  if (priv !== "none" && (f.v3_priv_key ? f.v3_priv_key.length < 8 : !stored?.v3_priv_key_set)) {
    return "The SNMPv3 privacy key must be at least 8 characters.";
  }
  return null;
}

function TargetFormFrame({ target, busy, onClose, dialogRef, nameRef, children }: {
  target: string | null;
  busy: boolean;
  onClose: () => void;
  dialogRef: RefObject<HTMLDialogElement | null>;
  nameRef: RefObject<HTMLInputElement | null>;
  children: ReactNode;
}) {
  const isEditing = target !== null;

  useLayoutEffect(() => {
    const dialog = dialogRef.current;
    if (!isEditing || !dialog) return;
    dialog.showModal();
    nameRef.current?.focus({ preventScroll: true });
    return () => dialog.close();
  }, [isEditing, dialogRef, nameRef]);

  if (!isEditing) return children;

  return (
    <dialog ref={dialogRef} className="target-edit-dialog" aria-labelledby="target-edit-title"
      onCancel={(event) => {
        event.preventDefault();
        if (!busy) onClose();
      }}>
      <header className="modal-head">
        <div className="mh-left">
          <span className="mh-ico"><Icon name="pencil" size={18} /></span>
          <h2 id="target-edit-title">Edit target: {target}</h2>
        </div>
        <button type="button" className="icon-btn" onClick={onClose} disabled={busy} aria-label="Close target editor">
          <Icon name="x" size={18} />
        </button>
      </header>
      {children}
    </dialog>
  );
}

export default function TargetManager({
  open, targets, onChanged, onRetarget, notify, editTarget, section,
}: { open: boolean; targets: Target[]; onChanged: () => void;
     onRetarget: (oldName: string, newName?: string) => void; notify: Notify; editTarget?: string | null; section: "targets" | "settings" }) {
  const tab = section;
  const [form, setForm] = useState<TargetInput>(BLANK);
  const [submitted, setSubmitted] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [settings, setSettings] = useState<RuntimeSettings | null>(null);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [certificate, setCertificate] = useState<IloCertificate | null>(null);
  const [certificateBusy, setCertificateBusy] = useState(false);
  const [certificateError, setCertificateError] = useState<string | null>(null);
  const certificateRequest = useRef(0);
  const editorDialogRef = useRef<HTMLDialogElement>(null);
  const nameRef = useRef<HTMLInputElement>(null);

  const loadSettings = () => {
    setSettingsError(null);
    fetchSettings()
      .then(setSettings)
      .catch((e) => setSettingsError(e instanceof Error ? e.message : "Could not read the settings"));
  };

  useEffect(() => {
    if (open && tab === "settings") loadSettings();
  }, [open, tab]);

  useEffect(() => {
    if (open) {
      setError(null);
    }
    else {
      certificateRequest.current += 1;
      setForm(BLANK); setEditing(null); setConfirmDelete(null); setError(null); setSubmitted(false);
      setCertificate(null); setCertificateError(null); setCertificateBusy(false);
    }
  }, [open]);

  const requestedTarget = editTarget && targets.some(target => target.name === editTarget) ? editTarget : null;
  useEffect(() => {
    if (open && tab === "targets" && requestedTarget) {
      const target = targets.find(item => item.name === requestedTarget);
      if (target) startEdit(target);
    }
  }, [open, tab, requestedTarget]);

  useEffect(() => {
    certificateRequest.current += 1;
    setCertificate(null);
    setCertificateError(null);
    setCertificateBusy(false);
  }, [form.type, form.address, form.port, form.timeout, editing]);

  if (!open) return null;

  const set = (patch: Partial<TargetInput>) => {
    if (["type", "address", "port", "timeout"].some((key) => key in patch)) {
      certificateRequest.current += 1;
      setCertificate(null);
      setCertificateError(null);
      setCertificateBusy(false);
    }
    setForm((f) => ({ ...f, ...patch }));
  };

  const stored = editing ? targets.find((t) => t.name === editing) : undefined;
  const communityStored = Boolean(stored?.community_set);
  const authKeyStored = Boolean(stored?.v3_auth_key_set);
  const privKeyStored = Boolean(stored?.v3_priv_key_set);
  const passwordStored = Boolean(stored?.password_set);
  const protocol = form.protocol ?? "v2c";
  const authProtocol = form.v3_auth_protocol ?? "none";
  const privProtocol = form.v3_priv_protocol ?? "none";
  const problem = targetProblem(form) ?? iloProblem(form, stored) ?? snmpProblem(form, stored);
  const privActive = privProtocol !== "none" && authProtocol !== "none";
  const customOn = Boolean(form.custom_oids);
  // A stored OID stays editable while the toggle is off, so it can be fixed or cleared.
  const oidFields = customOn || Boolean(form.cpu_oid?.trim() || form.mem_oid?.trim());
  // A hypervisor target is inventory-derived: its vSphere identity is not typed by hand.
  const isHv = form.type === "vmware";
  // An iLO target is added from Discover; here it is only ever edited.
  const isIlo = form.type === "ilo";

  const startEdit = (t: Target) => {
    setSubmitted(false);
    setConfirmDelete(null);
    setEditing(t.name);
    setForm({
      name: t.name, type: t.type, address: t.address,
      transport: t.type === "ilo" ? t.transport ?? "redfish" : t.transport ?? "pysnmp", protocol: t.protocol ?? "v2c",
      community: t.community, port: t.port,
      username: t.username, password: t.password, tls_pin: t.tls_pin, timeout: t.timeout,
      v3_user: t.v3_user, v3_auth_protocol: t.v3_auth_protocol ?? "none",
      v3_auth_key: t.v3_auth_key, v3_priv_protocol: t.v3_priv_protocol ?? "none",
      v3_priv_key: t.v3_priv_key,
      custom_oids: t.custom_oids ?? false, cpu_oid: t.cpu_oid ?? "", mem_oid: t.mem_oid ?? "",
      kind: t.kind, moid: t.moid, instance_uuid: t.instance_uuid,
      hypervisor: t.hypervisor, vm_name: t.vm_name,
    });
    setError(null);
  };

  const closeEditor = () => {
    certificateRequest.current += 1;
    editorDialogRef.current?.close();
    setEditing(null);
    setConfirmDelete(null);
    setForm(BLANK);
    setSubmitted(false);
    setError(null);
  };

  const inspectCertificate = async () => {
    const port = form.port ?? 443;
    const timeout = form.timeout ?? 5;
    if (!form.address.trim()) { setCertificateError("Enter the iLO management address first."); return; }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setCertificateError("iLO port must be between 1 and 65535."); return;
    }
    if (!Number.isInteger(timeout) || timeout < 1 || timeout > 30) {
      setCertificateError("iLO timeout must be between 1 and 30 seconds."); return;
    }
    const request = ++certificateRequest.current;
    setCertificateBusy(true); setCertificateError(null);
    try {
      const result = await inspectIloCertificate(form.address.trim(), port, timeout);
      if (request !== certificateRequest.current) return;
      setCertificate(result);
      set({ tls_pin: result.sha256 });
    } catch (e) {
      if (request !== certificateRequest.current) return;
      setCertificate(null);
      setCertificateError(e instanceof Error ? e.message : "Certificate inspection failed");
    } finally {
      if (request === certificateRequest.current) setCertificateBusy(false);
    }
  };

  const save = async () => {
    if (busy) return;
    setSubmitted(true);
    setError(null);
    if (problem) return;
    setBusy(true); setError(null);
    try {
      const payload = { ...form, name: form.name.trim(), address: form.address.trim() };
      if (editing) {
        await updateTarget(editing, payload);
        if (payload.name !== editing) onRetarget(editing, payload.name);
        notify(`Updated “${payload.name}”`);
      }
      else { await createTarget(payload); notify(`Added “${payload.name}”`); }
      closeEditor();
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally { setBusy(false); }
  };

  const remove = async (name: string) => {
    setBusy(true); setError(null);
    try {
      await deleteTarget(name);
      onRetarget(name);
      setConfirmDelete(null);
      if (editing === name) closeEditor();
      onChanged();
      // The server keeps the deleted row and its samples, alerts and uptime hours for a
      // short while, so Restore gives the device back with its chart — no credentials have
      // to cross the wire to do it. The buffer is brief, so the outcome is reported, not
      // promised.
      notify(`Deleted “${name}” — Restore brings the device and its history back`, "info", {
        label: "Restore device",
        onClick: async () => {
          try {
            const back = await restoreTarget(name);
            onChanged();
            notify(back.history
              ? `Restored “${name}” — device and its history back together`
              : `Restored “${name}” — its history had already been dropped`,
              back.history ? "success" : "info");
          } catch (e) { notify(e instanceof Error ? e.message : "Restore failed", "error"); }
        },
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Delete failed");
    } finally { setBusy(false); }
  };

  const saveSettings = async () => {
    if (!settings) return;
    setBusy(true); setError(null);
    try {
      const updated = await updateSettings(settings);
      setSettings(updated);
      onChanged();
      notify("Settings saved — applied live");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally { setBusy(false); }
  };

  return (
    <div className="workspace-page">
      <div className="modal">
        <div className="modal-head">
          <div className="mh-left">
            <span className="mh-ico"><Icon name="sliders" size={19} /></span>
            <div>
              <h2>{tab === "settings" ? "Monitoring settings" : "Targets"}</h2>
              <div className="mh-sub">{tab === "settings" ? "Collection and alert defaults" : "Configure devices and services"}</div>
            </div>
          </div>
        </div>

        {!editing && error && <div className="error-banner" role="alert"><Icon name="alert-triangle" size={18} />{error}</div>}

        {tab === "targets" && (
          <div className="modal-body">
            <MonitoringProfiles targets={targets} />
            <div className="mgr-list">
              {targets.map((t) => (
                <div key={t.name} className={`mgr-row t-${t.type}`}>
                  <span className="m-ico"><Icon name={TYPE_ICON[t.type] ?? "activity"} size={17} /></span>
                  <div className="mgr-info">
                    <span className="name">{t.name}</span>
                    <span className="addr">{t.type} · {t.address || "local host"}</span>
                  </div>
                  <div className="mgr-actions">
                    <button className="btn small ghost" disabled={busy && !editing} onClick={(event) => {
                      event.currentTarget.focus({ preventScroll: true });
                      startEdit(t);
                    }}><Icon name="pencil" size={14} />Edit</button>
                    {confirmDelete === t.name ? (
                      <>
                        <button className="btn small danger" disabled={busy} onClick={() => remove(t.name)}><Icon name="trash" size={14} />Confirm?</button>
                        <button className="btn small ghost" disabled={busy} onClick={() => setConfirmDelete(null)} aria-label={`Cancel removing ${t.name}`}>
                          <Icon name="x" size={14} />
                        </button>
                      </>
                    ) : (
                      <button className="btn small ghost" onClick={() => setConfirmDelete(t.name)} aria-label={`Delete ${t.name}`}><Icon name="trash" size={14} /></button>
                    )}
                  </div>
                </div>
              ))}
              {targets.length === 0 && (
                <div className="empty"><span className="e-ico"><Icon name="grid" size={22} /></span>No targets yet — add one below.</div>
              )}
            </div>

            <TargetFormFrame target={editing} busy={busy} onClose={closeEditor} dialogRef={editorDialogRef} nameRef={nameRef}>
            <form className="mgr-form" noValidate onSubmit={(event) => { event.preventDefault(); void save(); }}>
              {!editing && <h3><span className="f-ico"><Icon name="plus" size={16} /></span>Add target</h3>}
              <div className="field">
                <label htmlFor="tm-name">Name</label>
                <input id="tm-name" ref={nameRef} className="input" value={form.name} onChange={(e) => set({ name: e.target.value })} placeholder="e.g. Office router" />
              </div>
              <div className="form-grid">
                <div className="field">
                  <label htmlFor="tm-type">Type</label>
                  <select id="tm-type" className="select" value={form.type} disabled={isHv || isIlo}
                    onChange={(e) => {
                    const type = e.target.value as TargetType;
                    set({
                      type,
                      transport: type === "ilo" ? "redfish" : "pysnmp",
                      port: type === "ilo" ? 443 : type === "snmp" ? 161 : type === "service" ? 443 : undefined,
                      timeout: type === "ilo" ? 5 : undefined,
                    });
                  }}>
                    {TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                    {isHv && <option value="vmware">vmware (hypervisor)</option>}
                    {isIlo && <option value="ilo">ilo (management controller)</option>}
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="tm-addr">{form.type === "host" ? "Address (ignored for host)" : form.type === "service" ? "Host / IP" : form.type === "vmware" ? "Hypervisor endpoint (read-only)" : form.type === "ilo" ? "iLO management host / IP" : "Address / IP / URL"}</label>
                  <input id="tm-addr" className="input" value={form.address} disabled={isHv}
                    onChange={(e) => set({ address: e.target.value })}
                    placeholder={form.type === "http" ? "https://…" : form.type === "ilo" ? "ilo.corp.local or 192.168.1.10" : "192.168.1.1"} />
                </div>
              </div>
              {isHv && (
                <div className="tm-hv">
                  <div className="tm-hv-grid">
                    <div><span>Object</span><b>{form.kind === "host" ? "ESXi host" : "Virtual machine"}</b></div>
                    <div><span>Managed object</span><b className="mono">{form.moid || "—"}</b></div>
                    {form.vm_name && <div><span>vSphere name</span><b>{form.vm_name}</b></div>}
                    {form.hypervisor && <div><span>Runs on</span><b>{form.hypervisor}</b></div>}
                    {form.instance_uuid && <div><span>Instance UUID</span><b className="mono">{form.instance_uuid}</b></div>}
                  </div>
                  <p className="hint-text">
                    <Icon name="info" size={14} />
                    This changes the monitoring display name. The vSphere identity and endpoint come from the hypervisor inventory.
                  </p>
                </div>
              )}
              {form.type === "service" && (
                <div className="field">
                  <label htmlFor="tm-svc-port">Port</label>
                  <input id="tm-svc-port" className="input" type="number" min={1} max={65535} value={form.port ?? 443}
                    onChange={(e) => set({ port: Number(e.target.value) })} />
                </div>
              )}
              {form.type === "ilo" && (
                <div className="ilo-form">
                  <div className="form-grid">
                    <div className="field">
                      <label htmlFor="tm-ilo-transport">Transport</label>
                      <select id="tm-ilo-transport" className="select" value={form.transport === "mock" ? "mock" : form.transport === "snmp" ? "snmp" : "redfish"}
                        onChange={(e) => set({ transport: e.target.value as "mock" | "redfish" | "snmp", port: e.target.value === "snmp" ? 161 : 443 })}>
                        <option value="redfish">Redfish (real iLO)</option>
                        <option value="snmp">SNMP (HPE MIBs)</option>
                        <option value="mock">mock (simulated)</option>
                      </select>
                    </div>
                    <div className="field">
                      <label htmlFor="tm-ilo-port">{form.transport === "snmp" ? "SNMP UDP port" : "HTTPS port"}</label>
                      <input id="tm-ilo-port" className="input" type="number" min={1} max={65535} value={form.port ?? (form.transport === "snmp" ? 161 : 443)}
                        onChange={(e) => set({ port: Number(e.target.value) })} />
                    </div>
                    {form.transport !== "snmp" && (
                    <div className="field">
                      <label htmlFor="tm-ilo-user">iLO username</label>
                      <input id="tm-ilo-user" className="input" value={form.username ?? ""} onChange={(e) => set({ username: e.target.value })}
                        placeholder="e.g. noc-monitor" autoComplete="off" />
                    </div>
                    )}
                    {form.transport !== "snmp" && (
                    <div className="field">
                      <label htmlFor="tm-ilo-password">iLO password</label>
                      <input id="tm-ilo-password" className="input" type="password" value={form.password ?? ""}
                        onChange={(e) => set({ password: e.target.value })} autoComplete="new-password"
                        placeholder={passwordStored ? "stored — leave blank to keep" : "read-only account password"} />
                      {passwordStored && <p className="hint-text"><Icon name="shield-check" size={14} />Stored, never sent back. Blank keeps it.</p>}
                    </div>
                    )}
                    <div className="field">
                      <label htmlFor="tm-ilo-timeout">Timeout (seconds)</label>
                      <input id="tm-ilo-timeout" className="input" type="number" min={1} max={30} value={form.timeout ?? 5}
                        onChange={(e) => set({ timeout: Number(e.target.value) })} />
                    </div>
                  </div>
                  {form.transport === "mock" && (
                    <p className="hint-text"><Icon name="info" size={14} />The mock transport simulates an HPE server. Address, credentials and TLS pin are stored but no network connection is made.</p>
                  )}
                  {form.transport === "snmp" && (
                    <div className="snmp-form ilo-snmp">
                      <div className="field full">
                        <label htmlFor="tm-ilo-snmp-protocol">Protocol version</label>
                        <select id="tm-ilo-snmp-protocol" className="select" value={protocol} onChange={(e) => set({ protocol: e.target.value as SnmpProtocol })}>
                          {SNMP_PROTOCOLS.map((p) => <option key={p} value={p}>{p === "v2c" ? "v2c — recommended" : p}</option>)}
                        </select>
                        <p className="hint-text"><Icon name="info" size={14} />iLO does not implement HOST-RESOURCES-MIB; CPU/memory are read from the HPE enterprise MIBs (read-only GET/walk).</p>
                      </div>
                      {protocol !== "v3" ? (
                        <div className="field">
                          <label htmlFor="tm-ilo-snmp-community">Community (read-only)</label>
                          <input id="tm-ilo-snmp-community" className="input" type="password" value={form.community ?? ""} onChange={(e) => set({ community: e.target.value })}
                            placeholder={communityStored ? "stored — leave blank to keep" : "public"} autoComplete="new-password" />
                          {communityStored && <p className="hint-text"><Icon name="info" size={14} />Stored, never sent back. Blank keeps it.</p>}
                        </div>
                      ) : (
                        <div className="snmp-v3">
                          <div className="field">
                            <label htmlFor="tm-ilo-snmp-v3-user">Security username</label>
                            <input id="tm-ilo-snmp-v3-user" className="input" value={form.v3_user ?? ""} onChange={(e) => set({ v3_user: e.target.value })} autoComplete="off" />
                          </div>
                          <div className="form-grid">
                            <div className="field">
                              <label htmlFor="tm-ilo-snmp-v3-auth">Authentication</label>
                              <select id="tm-ilo-snmp-v3-auth" className="select" value={authProtocol} onChange={(e) => set({ v3_auth_protocol: e.target.value as SnmpAuthProtocol })}>
                                {SNMP_AUTH_PROTOCOLS.map((p) => <option key={p} value={p}>{AUTH_LABEL[p]}</option>)}
                              </select>
                            </div>
                            <div className="field">
                              <label htmlFor="tm-ilo-snmp-v3-priv">Privacy (encryption)</label>
                              <select id="tm-ilo-snmp-v3-priv" className="select" value={privProtocol} onChange={(e) => set({ v3_priv_protocol: e.target.value as SnmpPrivProtocol })}>
                                {SNMP_PRIV_PROTOCOLS.map((p) => <option key={p} value={p}>{PRIV_LABEL[p]}</option>)}
                              </select>
                            </div>
                            {authProtocol !== "none" && (
                              <div className="field">
                                <label htmlFor="tm-ilo-snmp-v3-auth-key">Auth key</label>
                                <input id="tm-ilo-snmp-v3-auth-key" className="input" type="password" value={form.v3_auth_key ?? ""}
                                  onChange={(e) => set({ v3_auth_key: e.target.value })} autoComplete="new-password"
                                  placeholder={authKeyStored ? "stored — leave blank to keep" : "at least 8 characters"} />
                              </div>
                            )}
                            {privProtocol !== "none" && (
                              <div className="field">
                                <label htmlFor="tm-ilo-snmp-v3-priv-key">Privacy key</label>
                                <input id="tm-ilo-snmp-v3-priv-key" className="input" type="password" value={form.v3_priv_key ?? ""}
                                  onChange={(e) => set({ v3_priv_key: e.target.value })} autoComplete="new-password"
                                  placeholder={privKeyStored ? "stored — leave blank to keep" : "at least 8 characters"} />
                              </div>
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                  {form.transport === "redfish" && (
                    <div className="ilo-tls">
                      <div className="ilo-tls-head">
                        <span className="f-ico"><Icon name="shield-check" size={16} /></span>
                        <div className="ilo-tls-title">
                          <strong>TLS certificate pin</strong>
                          <span>Inspect first; credentials are sent only after the certificate is trusted.</span>
                        </div>
                        <button type="button" className="btn small ghost" disabled={certificateBusy || !form.address.trim()} onClick={inspectCertificate}>
                          <Icon name={certificateBusy ? "refresh" : "shield-check"} size={14} />
                          {certificateBusy ? "Inspecting…" : certificate ? "Inspect again" : "Inspect certificate"}
                        </button>
                      </div>
                      <div className="field">
                        <label htmlFor="tm-ilo-pin">SHA-256 pin (blank = system CA trust)</label>
                        <input id="tm-ilo-pin" className="input mono" value={form.tls_pin ?? ""} spellCheck={false} autoComplete="off"
                          onChange={(e) => set({ tls_pin: e.target.value })} placeholder="64 hex digits, optionally colon-separated" />
                      </div>
                      {certificate && (
                        <div className="ilo-cert">
                          <Icon name="check-circle" size={15} />
                          <div>
                            <b>{certificate.display}</b>
                            <span>{certificate.tls_version || "TLS"} · {certificate.bytes} bytes · saved as the target pin</span>
                          </div>
                        </div>
                      )}
                      {certificateError && <p className="form-problem ilo-form-error"><Icon name="alert-triangle" size={14} />{certificateError}</p>}
                    </div>
                  )}
                  <p className="hint-text"><Icon name="shield" size={14} />{form.transport === "snmp" ? "Read-only SNMP GET/walk only (never SET). This monitor never changes power state, resets hardware, or edits iLO/server configuration." : "Read-only Redfish GETs only. This monitor never changes power state, resets hardware, or edits iLO/server configuration."}</p>
                </div>
              )}
              {form.type === "snmp" && (
                <div className="snmp-form">
                  <div className="form-grid">
                    <div className="field">
                      <label htmlFor="tm-transport">Transport</label>
                      <select id="tm-transport" className="select" value={form.transport} onChange={(e) => set({ transport: e.target.value as "mock" | "pysnmp" })}>
                        <option value="pysnmp">pysnmp (real)</option>
                        <option value="mock">mock (simulated)</option>
                      </select>
                    </div>
                    <div className="field">
                      <label htmlFor="tm-port">UDP port</label>
                      <input id="tm-port" className="input" type="number" min={1} max={65535} value={form.port ?? 161} onChange={(e) => set({ port: Number(e.target.value) })} />
                    </div>
                    <div className="field full">
                      <label htmlFor="tm-protocol">Protocol version</label>
                      <select id="tm-protocol" className="select" value={protocol} onChange={(e) => set({ protocol: e.target.value as SnmpProtocol })}>
                        {SNMP_PROTOCOLS.map((p) => <option key={p} value={p}>{p === "v2c" ? "v2c — recommended" : p}</option>)}
                      </select>
                      <p className="hint-text"><Icon name="info" size={14} />{PROTOCOL_HINT[protocol]}</p>
                    </div>
                  </div>

                  {form.transport === "mock" && (
                    <p className="hint-text"><Icon name="info" size={14} />The mock transport simulates a switch, so the version, credentials and monitoring OIDs below are stored but never used.</p>
                  )}

                  {protocol !== "v3" ? (
                    <div className="field">
                      <label htmlFor="tm-community">Community (read-only)</label>
                      <input id="tm-community" className="input" type="password" value={form.community ?? ""} onChange={(e) => set({ community: e.target.value })}
                        placeholder={communityStored ? "stored — leave blank to keep" : "public"} autoComplete="new-password" />
                      {communityStored && (
                        <p className="hint-text"><Icon name="info" size={14} />A community is stored but never sent back to the browser. Leave blank to keep it, or type a new one to replace it.</p>
                      )}
                    </div>
                  ) : (
                    <div className="snmp-v3">
                      <div className="field">
                        <label htmlFor="tm-v3-user">Security username</label>
                        <input id="tm-v3-user" className="input" value={form.v3_user ?? ""} onChange={(e) => set({ v3_user: e.target.value })}
                          placeholder="e.g. noc-monitor" autoComplete="off" />
                      </div>
                      <div className="form-grid">
                        <div className="field">
                          <label htmlFor="tm-v3-auth">Authentication</label>
                          <select id="tm-v3-auth" className="select" value={authProtocol} onChange={(e) => set({ v3_auth_protocol: e.target.value as SnmpAuthProtocol })}>
                            {SNMP_AUTH_PROTOCOLS.map((p) => <option key={p} value={p}>{AUTH_LABEL[p]}</option>)}
                          </select>
                        </div>
                        <div className="field">
                          <label htmlFor="tm-v3-priv">Privacy (encryption)</label>
                          <select id="tm-v3-priv" className="select" value={privProtocol} onChange={(e) => set({ v3_priv_protocol: e.target.value as SnmpPrivProtocol })}>
                            {SNMP_PRIV_PROTOCOLS.map((p) => <option key={p} value={p}>{PRIV_LABEL[p]}</option>)}
                          </select>
                        </div>
                        {authProtocol !== "none" && (
                          <div className="field">
                            <label htmlFor="tm-v3-auth-key">Auth key</label>
                            <input id="tm-v3-auth-key" className="input" type="password" value={form.v3_auth_key ?? ""}
                              onChange={(e) => set({ v3_auth_key: e.target.value })} autoComplete="new-password"
                              placeholder={authKeyStored ? "stored — leave blank to keep" : "at least 8 characters"} />
                            {authKeyStored && <p className="hint-text"><Icon name="shield-check" size={14} />Stored, never sent back. Blank keeps it.</p>}
                          </div>
                        )}
                        {privProtocol !== "none" && (
                          <div className="field">
                            <label htmlFor="tm-v3-priv-key">Privacy key</label>
                            <input id="tm-v3-priv-key" className="input" type="password" value={form.v3_priv_key ?? ""}
                              onChange={(e) => set({ v3_priv_key: e.target.value })} autoComplete="new-password"
                              placeholder={privKeyStored ? "stored — leave blank to keep" : "at least 8 characters"} />
                            {privKeyStored && <p className="hint-text"><Icon name="shield-check" size={14} />Stored, never sent back. Blank keeps it.</p>}
                          </div>
                        )}
                      </div>
                      <p className="hint-text sec-level">
                        <Icon name={privActive ? "shield-check" : authProtocol !== "none" ? "shield" : "info"} size={14} />
                        {privActive
                          ? `authPriv — ${AUTH_LABEL[authProtocol]} authentication with ${PRIV_LABEL[privProtocol]} encryption.`
                          : authProtocol !== "none"
                            ? `authNoPriv — ${AUTH_LABEL[authProtocol]} authentication, traffic is not encrypted.`
                            : "noAuthNoPriv — the username alone identifies you; nothing is authenticated or encrypted."}
                      </p>
                    </div>
                  )}
                  <div className="snmp-oids">
                    <div className="oid-head">
                      <span className="f-ico"><Icon name="cpu" size={16} /></span>
                      <div className="oid-title">
                        <strong>Custom monitoring OIDs</strong>
                        <span>{customOn ? "CPU and memory come from the OIDs below" : "CPU and memory come from the standard MIB"}</span>
                      </div>
                      <button type="button" role="switch" aria-checked={customOn} aria-label="Custom monitoring OIDs"
                        className={`switch ${customOn ? "on" : ""}`} onClick={() => set({ custom_oids: !customOn })}>
                        <span className="knob" />
                      </button>
                    </div>
                    <p className="hint-text">
                      <Icon name="info" size={14} />
                      {customOn
                        ? "Each OID must report a percentage (0–100). An exact instance is read with GET; if the agent has nothing there, the subtree is walked and averaged. Leave a field blank to keep the standard OID for that metric."
                        : "Off — polling reads hrProcessorLoad and hrStorageTable from HOST-RESOURCES-MIB. OIDs you find in the explorer are only used once this is on."}
                    </p>
                    {oidFields && (
                      <div className="form-grid">
                        <div className="field">
                          <label htmlFor="tm-cpu-oid">CPU OID</label>
                          <input id="tm-cpu-oid" className="input mono" value={form.cpu_oid ?? ""} spellCheck={false} autoComplete="off"
                            onChange={(e) => set({ cpu_oid: e.target.value })} placeholder="blank = hrProcessorLoad" />
                        </div>
                        <div className="field">
                          <label htmlFor="tm-mem-oid">Memory OID</label>
                          <input id="tm-mem-oid" className="input mono" value={form.mem_oid ?? ""} spellCheck={false} autoComplete="off"
                            onChange={(e) => set({ mem_oid: e.target.value })} placeholder="blank = hrStorageTable" />
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              )}
              {submitted && problem && <p className="form-problem" role="alert"><Icon name="alert-triangle" size={14} />{problem}</p>}
              {editing && error && <p className="form-problem" role="alert"><Icon name="alert-triangle" size={14} />{error}</p>}
              <div className="form-actions">
                <button type="submit" className="btn" disabled={busy}>
                  <Icon name={editing ? "check" : "plus"} size={16} />{editing ? "Save changes" : "Add target"}
                </button>
                {editing && <button type="button" className="btn ghost" disabled={busy} onClick={closeEditor}>Cancel</button>}
                {editing && isHv && form.kind === "vm" && (
                  <button type="button" className={`btn ${confirmDelete === editing ? "danger" : "ghost"}`} disabled={busy}
                    onClick={() => confirmDelete === editing ? void remove(editing) : setConfirmDelete(editing)}>
                    <Icon name="trash" size={14} />{confirmDelete === editing ? "Confirm stop monitoring" : "Stop monitoring VM"}
                  </button>
                )}
                {editing && isHv && form.kind === "vm" && confirmDelete === editing && (
                  <button type="button" className="btn ghost" disabled={busy} onClick={() => setConfirmDelete(null)} aria-label="Cancel stopping VM monitoring">
                    <Icon name="x" size={16} />
                  </button>
                )}
              </div>
            </form>
            </TargetFormFrame>
          </div>
        )}

        {tab === "settings" && !settings && (
          <div className="modal-body">
            <p className="form-problem"><Icon name="alert-triangle" size={14} />
              {settingsError ?? "Loading settings…"}</p>
            {settingsError && (
              <div className="form-actions">
                <button className="btn ghost" onClick={loadSettings}><Icon name="refresh" size={16} />Retry</button>
              </div>
            )}
          </div>
        )}

        {tab === "settings" && settings && (
          <div className="modal-body">
            <div className="mgr-form">
              <h3><span className="f-ico"><Icon name="sliders" size={16} /></span>Collection &amp; alerting</h3>
              <div className="field">
                <label htmlFor="set-interval">Collection interval (seconds)</label>
                <input id="set-interval" className="input" type="number" min={1} value={settings.interval_seconds}
                  onChange={(e) => setSettings({ ...settings, interval_seconds: Number(e.target.value) })} />
              </div>
              <div className="field">
                <label htmlFor="set-latency">Latency alert threshold (ms)</label>
                <input id="set-latency" className="input" type="number" min={1} value={settings.latency_threshold_ms}
                  onChange={(e) => setSettings({ ...settings, latency_threshold_ms: Number(e.target.value) })} />
              </div>
              <div className="field">
                <label htmlFor="set-down">Failed checks before "down" alert</label>
                <input id="set-down" className="input" type="number" min={1} value={settings.down_after_samples}
                  onChange={(e) => setSettings({ ...settings, down_after_samples: Number(e.target.value) })} />
              </div>
              <div className="field">
                <label htmlFor="set-sla">SLA availability target (%)</label>
                <input id="set-sla" className="input" type="number" min={0.001} max={100} step={0.001} value={settings.sla_target_pct}
                  onChange={(e) => setSettings({ ...settings, sla_target_pct: Number(e.target.value) })} />
              </div>
              <div className="form-actions">
                <button className="btn success" disabled={busy} onClick={saveSettings}><Icon name="check" size={16} />Save settings</button>
              </div>
              <p className="hint-text"><Icon name="info" size={14} />Changes apply live — no restart needed. The SLA target is used by the Reports view.</p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
