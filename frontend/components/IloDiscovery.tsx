"use client";

import { useState } from "react";
import Icon from "@/components/Icon";
import IloFacts from "@/components/IloFacts";
import type { Notify } from "@/components/Toast";
import {
  createTarget, inspectIloCertificate, probeIlo,
  type IloProbeInput, type IloProbeResult, type SnmpAuthProtocol, type SnmpPrivProtocol,
  type SnmpProtocol, type Target,
} from "@/lib/api";
import { isPrivateCidr } from "@/lib/cidr";

type Approach = "snmp" | "redfish";

const AUTH_PROTOCOLS = ["none", "md5", "sha", "sha224", "sha256", "sha384", "sha512"];
const PRIV_PROTOCOLS = ["none", "des", "aes", "aes192", "aes256"];

/** Read one iLO over SNMP (HPE MIBs) or Redfish REST, then optionally promote it to a target. */
export default function IloDiscovery({ notify, onChanged }: { notify: Notify; onChanged: () => void }) {
  const [approach, setApproach] = useState<Approach>("snmp");
  const [device, setDevice] = useState("");
  const [port, setPort] = useState("161");
  const [protocol, setProtocol] = useState<SnmpProtocol>("v2c");
  const [community, setCommunity] = useState("public");
  const [v3User, setV3User] = useState("");
  const [v3Auth, setV3Auth] = useState("none");
  const [v3AuthKey, setV3AuthKey] = useState("");
  const [v3Priv, setV3Priv] = useState("none");
  const [v3PrivKey, setV3PrivKey] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [pin, setPin] = useState("");
  const [certInfo, setCertInfo] = useState<string | null>(null);
  const [mock, setMock] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [allowPublic, setAllowPublic] = useState(false);
  const [busy, setBusy] = useState(false);
  const [certBusy, setCertBusy] = useState(false);
  const [promoting, setPromoting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<IloProbeResult | null>(null);

  const isSnmp = approach === "snmp";
  const isPrivate = isPrivateCidr(device);
  const needsPublic = !isPrivate && !mock;

  function switchApproach(next: Approach) {
    setApproach(next);
    setPort(next === "snmp" ? "161" : "443");
    setResult(null);
    setError(null);
    setCertInfo(null);
  }

  function payload(): IloProbeInput {
    const base = {
      device: device.trim(), approach, mock, allow_public: allowPublic,
      port: port.trim() ? Number(port) : undefined,
      timeout: 8,
    };
    if (isSnmp) {
      return {
        ...base, protocol,
        community: protocol === "v3" ? undefined : community,
        ...(protocol === "v3" ? {
          v3_user: v3User, v3_auth_protocol: v3Auth as SnmpAuthProtocol, v3_auth_key: v3AuthKey,
          v3_priv_protocol: v3Priv as SnmpPrivProtocol, v3_priv_key: v3PrivKey,
        } : {}),
      };
    }
    return { ...base, username, password, tls_pin: pin || undefined };
  }

  async function read() {
    setBusy(true);
    setError(null);
    try {
      const res = await probeIlo(payload());
      setResult(res);
      if (!res.up) {
        const why = (res.extra as { error?: string } | null)?.error;
        notify(why ? `iLO read failed — ${why}` : "iLO did not respond.", "error");
      } else {
        notify(`Read ${res.device} over ${res.approach === "snmp" ? "SNMP" : "Redfish"}.`, "success");
      }
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
      setResult(null);
    } finally {
      setBusy(false);
    }
  }

  async function inspectCert() {
    setCertBusy(true);
    setError(null);
    try {
      const cert = await inspectIloCertificate(device.trim(), port.trim() ? Number(port) : 443, 8);
      setPin(cert.sha256);
      setCertInfo(`${cert.display} · ${cert.tls_version} · SHA-256 pinned`);
      notify("Certificate inspected — pin captured. No credentials were sent.", "success");
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setCertBusy(false);
    }
  }

  async function monitor() {
    if (!result) return;
    setPromoting(true);
    try {
      const p = payload();
      await createTarget({
        name: `iLO ${result.device}`,
        type: "ilo",
        address: result.device,
        transport: mock ? "mock" : approach,
        port: p.port,
        timeout: 8,
        ...(isSnmp
          ? {
              protocol, community: protocol === "v3" ? undefined : community,
              ...(protocol === "v3" ? {
                v3_user: v3User, v3_auth_protocol: v3Auth as SnmpAuthProtocol, v3_auth_key: v3AuthKey,
                v3_priv_protocol: v3Priv as SnmpPrivProtocol, v3_priv_key: v3PrivKey,
              } : {}),
            }
          : { username, password, tls_pin: pin || undefined }),
      });
      notify(`Monitoring iLO ${result.device}.`, "success");
      onChanged();
    } catch (exc) {
      notify(exc instanceof Error ? exc.message : String(exc), "error");
    } finally {
      setPromoting(false);
    }
  }

  const pseudo: Target | null = result ? {
    name: `iLO ${result.device}`, type: "ilo", address: result.device,
    latest: {
      ts: Date.now() / 1000, up: result.up ? 1 : 0, latency_ms: result.latency_ms,
      status_code: null, cpu: result.cpu, mem: result.mem, extra: result.extra,
    },
  } : null;

  const canRead = !!device.trim() && authorized && !busy && (!needsPublic || allowPublic);

  return (
    <div className="dis-deep dis-ilo">
      <div className="dis-deep-head">
        <span className="dis-deep-ico ilo-ico"><Icon name="server" size={18} /></span>
        <div className="dis-deep-title">
          <h3>HPE iLO <span className="dis-deep-badge ilo-badge">management</span></h3>
          <p>Read a server&apos;s iLO over SNMP (HPE MIBs) or Redfish REST — read-only</p>
        </div>
        <div className="dis-ilo-approach" role="tablist" aria-label="iLO approach">
          <button role="tab" aria-selected={isSnmp} className={`chip ${isSnmp ? "active" : ""}`} onClick={() => switchApproach("snmp")}>
            <Icon name="network" size={13} />SNMP
          </button>
          <button role="tab" aria-selected={!isSnmp} className={`chip ${!isSnmp ? "active" : ""}`} onClick={() => switchApproach("redfish")}>
            <Icon name="globe" size={13} />Redfish REST
          </button>
        </div>
      </div>

      <div className="dis-deep-warn">
        <Icon name="alert-triangle" size={15} />
        <span>
          {isSnmp
            ? "SNMP reads the HPE enterprise MIBs (GET/walk only, never SET). iLO does not implement HOST-RESOURCES-MIB, so CPU/memory come from HPE OIDs."
            : "Redfish is GET-only. The certificate is verified (system CA or an explicit SHA-256 pin) before any credentials are sent. Use a read-only iLO account."}
        </span>
      </div>

      <div className="dis-deep-opts ilo-opts">
        <div className="field">
          <label htmlFor="ilo-device">iLO address</label>
          <input id="ilo-device" className="input" value={device} onChange={(e) => setDevice(e.target.value)}
            placeholder="192.168.201.254" spellCheck={false} disabled={busy}
            onKeyDown={(e) => { if (e.key === "Enter" && canRead) read(); }} />
          <p className="hint-text"><Icon name="info" size={14} />A single iLO management IP (no ranges).</p>
          {needsPublic && (
            <label className="dis-deep-auth">
              <input type="checkbox" checked={allowPublic} onChange={(e) => setAllowPublic(e.target.checked)} disabled={busy} />
              Allow public address — I am authorized to query it
            </label>
          )}
        </div>
        <div className="field">
          <label htmlFor="ilo-port">Port</label>
          <input id="ilo-port" className="input" value={port} onChange={(e) => setPort(e.target.value)}
            placeholder={isSnmp ? "161" : "443"} inputMode="numeric" disabled={busy} />
        </div>

        {isSnmp ? (
          <>
            <div className="field">
              <label htmlFor="ilo-protocol">SNMP protocol</label>
              <select id="ilo-protocol" className="input" value={protocol} onChange={(e) => setProtocol(e.target.value as SnmpProtocol)} disabled={busy}>
                <option value="v1">v1</option>
                <option value="v2c">v2c</option>
                <option value="v3">v3</option>
              </select>
            </div>
            {protocol === "v3" ? (
              <>
                <div className="field">
                  <label htmlFor="ilo-v3-user">Security username</label>
                  <input id="ilo-v3-user" className="input" value={v3User} onChange={(e) => setV3User(e.target.value)} spellCheck={false} disabled={busy} />
                </div>
                <div className="field">
                  <label htmlFor="ilo-v3-auth">Auth protocol</label>
                  <select id="ilo-v3-auth" className="input" value={v3Auth} onChange={(e) => setV3Auth(e.target.value)} disabled={busy}>
                    {AUTH_PROTOCOLS.map((p) => <option key={p} value={p}>{p}</option>)}
                  </select>
                </div>
                {v3Auth !== "none" && (
                  <div className="field">
                    <label htmlFor="ilo-v3-auth-key">Auth key</label>
                    <input id="ilo-v3-auth-key" className="input" type="password" value={v3AuthKey} onChange={(e) => setV3AuthKey(e.target.value)} disabled={busy} />
                  </div>
                )}
                <div className="field">
                  <label htmlFor="ilo-v3-priv">Privacy protocol</label>
                  <select id="ilo-v3-priv" className="input" value={v3Priv} onChange={(e) => setV3Priv(e.target.value)} disabled={busy}>
                    {PRIV_PROTOCOLS.map((p) => <option key={p} value={p}>{p}</option>)}
                  </select>
                </div>
                {v3Priv !== "none" && (
                  <div className="field">
                    <label htmlFor="ilo-v3-priv-key">Privacy key</label>
                    <input id="ilo-v3-priv-key" className="input" type="password" value={v3PrivKey} onChange={(e) => setV3PrivKey(e.target.value)} disabled={busy} />
                  </div>
                )}
              </>
            ) : (
              <div className="field">
                <label htmlFor="ilo-community">Read-only community</label>
                <input id="ilo-community" className="input" value={community} onChange={(e) => setCommunity(e.target.value)} placeholder="public" spellCheck={false} disabled={busy} />
              </div>
            )}
          </>
        ) : (
          <>
            <div className="field">
              <label htmlFor="ilo-user">Username (read-only)</label>
              <input id="ilo-user" className="input" value={username} onChange={(e) => setUsername(e.target.value)} spellCheck={false} disabled={busy} autoComplete="off" />
            </div>
            <div className="field">
              <label htmlFor="ilo-pass">Password</label>
              <input id="ilo-pass" className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} disabled={busy} autoComplete="new-password" />
            </div>
            <div className="field ilo-cert-field">
              <label htmlFor="ilo-pin">TLS certificate pin (SHA-256)</label>
              <input id="ilo-pin" className="input" value={pin} onChange={(e) => setPin(e.target.value)} placeholder="inspect to capture, or paste" spellCheck={false} disabled={busy} />
              <button className="btn small ghost" onClick={inspectCert} disabled={certBusy || !device.trim()}>
                <Icon name="shield" size={14} />{certBusy ? "Inspecting…" : "Inspect certificate"}
              </button>
              {certInfo && <p className="hint-text"><Icon name="check-circle" size={14} />{certInfo}</p>}
            </div>
          </>
        )}

        <label className="dis-deep-check">
          <input type="checkbox" checked={mock} onChange={(e) => setMock(e.target.checked)} disabled={busy} />
          Mock mode <span className="dis-flag">no device needed</span>
        </label>
      </div>

      {error && <div className="dis-err"><Icon name="alert-triangle" size={14} />{error}</div>}

      <div className="dis-deep-foot">
        <label className="dis-deep-auth">
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} disabled={busy} />
          I manage this iLO / am authorized to query it
        </label>
        <button className="btn success" onClick={read} disabled={!canRead}>
          <Icon name="refresh" size={16} />{busy ? "Reading…" : "Read iLO"}
        </button>
      </div>

      {pseudo && (
        <div className="dis-ilo-result">
          <div className="dis-results-head">
            <h3><Icon name="server" size={16} />iLO facts<span className={`dis-mode ${result?.mock ? "mock" : approach}`}>{result?.mock ? "mock" : approach}</span></h3>
            <div className="dis-results-actions">
              <span className={`dis-status ${result?.up ? "done" : "error"}`}><span className="dot" />{result?.up ? "reachable" : "no response"}</span>
              <button className="btn small success" onClick={monitor} disabled={promoting || !result?.up}>
                <Icon name="plus" size={14} />{promoting ? "Adding…" : "Monitor"}
              </button>
            </div>
          </div>
          <IloFacts target={pseudo} />
        </div>
      )}
    </div>
  );
}