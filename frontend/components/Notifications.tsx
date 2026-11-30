"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  fetchNotifications, testNotification, updateNotifications,
  type ChannelId, type NotificationConfig, type NotificationLogEntry, type TestResult,
} from "@/lib/api";
import type { NotifPermission } from "@/lib/useBrowserNotifications";
import Icon, { type IconName } from "@/components/Icon";
import type { Notify } from "@/components/Toast";

const POLL_MS = 4000;

const CHANNEL_META: { id: ChannelId; name: string; tagline: string; icon: IconName }[] = [
  { id: "telegram", name: "Telegram", tagline: "Push to a chat via your own bot", icon: "send" },
  { id: "slack", name: "Slack", tagline: "Post to a channel via incoming webhook", icon: "hash" },
  { id: "ntfy", name: "ntfy", tagline: "Simple push to your phone — no account", icon: "bell-ring" },
  { id: "email", name: "Email · SMTP", tagline: "Send through your mail server", icon: "mail" },
  { id: "webhook", name: "Generic webhook", tagline: "POST JSON to any endpoint", icon: "link" },
];

function fmtTime(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function isConfigured(id: ChannelId, c: NotificationConfig): boolean {
  switch (id) {
    case "telegram": return Boolean((c.telegram.bot_token || c.telegram.bot_token_set) && c.telegram.chat_id);
    case "slack": return Boolean(c.slack.webhook_url || c.slack.webhook_url_set);
    case "ntfy": return Boolean(c.ntfy.topic);
    case "email": return Boolean(c.email.host && c.email.to);
    case "webhook": return Boolean(c.webhook.url || c.webhook.url_set);
  }
}

function Switch({ checked, onChange, label, disabled }: {
  checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean;
}) {
  return (
    <button type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled}
      className={`switch ${checked ? "on" : ""}`} onClick={() => onChange(!checked)}>
      <span className="knob" />
    </button>
  );
}

function SecretInput({ id, value, set, placeholder, onChange }: {
  id: string; value: string; set?: boolean; placeholder: string; onChange: (v: string) => void;
}) {
  return (
    <div className="nt-secret">
      <Icon name="key" size={14} />
      <input id={id} className="input" type="password" autoComplete="off" value={value}
        placeholder={set ? "Configured — leave blank to keep" : placeholder}
        onChange={(e) => onChange(e.target.value)} />
    </div>
  );
}

export default function Notifications({
  open, onClose, notify, browser,
}: {
  open: boolean; onClose: () => void; notify: Notify;
  browser: { enabled: boolean; setEnabled: (v: boolean) => void; permission: NotifPermission; requestPermission: () => Promise<NotifPermission> };
}) {
  const [config, setConfig] = useState<NotificationConfig | null>(null);
  const [log, setLog] = useState<NotificationLogEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState<ChannelId | null>(null);
  const [results, setResults] = useState<Partial<Record<ChannelId, TestResult>>>({});
  const configRef = useRef<NotificationConfig | null>(null);
  configRef.current = config;

  const load = useCallback(async (initial: boolean) => {
    try {
      const data = await fetchNotifications();
      setLog(data.log);
      if (initial) setConfig(data.config);
      setError(null);
    } catch (e) {
      if (initial) setError(e instanceof Error ? e.message : "Cannot load notification settings");
    } finally {
      if (initial) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    setLoading(true);
    setResults({});
    load(true);
    const id = setInterval(() => load(false), POLL_MS);
    return () => clearInterval(id);
  }, [open, load]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const setChannel = (id: ChannelId, patch: Record<string, unknown>) =>
    setConfig((c) => (c ? { ...c, [id]: { ...c[id], ...patch } } : c));

  const save = async (silent = false): Promise<boolean> => {
    if (!config) return false;
    const submitted = config;
    setBusy(true);
    if (!silent) setError(null);
    try {
      const data = await updateNotifications(submitted);
      const unchanged = configRef.current === submitted;
      if (unchanged) setConfig(data.config);
      setLog(data.log);
      if (!silent) notify(unchanged ? "Notification settings saved"
        : "Settings saved; newer edits are still unsaved", unchanged ? "success" : "info");
      return true;
    } catch (e) {
      if (!silent) setError(e instanceof Error ? e.message : "Save failed");
      return false;
    } finally { setBusy(false); }
  };

  const runTest = async (id: ChannelId) => {
    const submitted = config;
    setTesting(id);
    setResults((r) => ({ ...r, [id]: undefined }));
    const saved = await save(true);
    if (!saved) { setTesting(null); notify("Save your settings before testing", "error"); return; }
    if (configRef.current !== submitted) {
      setTesting(null);
      notify("Settings changed while saving — test not sent", "info");
      return;
    }
    try {
      const result = await testNotification(id);
      setResults((r) => ({ ...r, [id]: result }));
      notify(result.ok ? `Test sent via ${id}` : `Test failed: ${result.detail}`, result.ok ? "success" : "error");
      load(false);
    } catch (e) {
      const detail = e instanceof Error ? e.message : "Test failed";
      setResults((r) => ({ ...r, [id]: { channel: id, ok: false, detail } }));
      notify(detail, "error");
    } finally { setTesting(null); }
  };

  const toggleBrowser = async (v: boolean) => {
    if (v && browser.permission !== "granted") {
      const p = await browser.requestPermission();
      if (p !== "granted") { notify("Browser permission denied — desktop alerts stay off", "error"); return; }
    }
    browser.setEnabled(v);
    notify(v ? "Desktop alerts on" : "Desktop alerts off", "info");
  };

  const enabledCount = config ? CHANNEL_META.filter((m) => config[m.id].enabled).length : 0;

  const renderFields = (id: ChannelId) => {
    if (!config) return null;
    switch (id) {
      case "telegram":
        return (
          <>
            <div className="field"><label htmlFor="nt-tg-token">Bot token</label>
              <SecretInput id="nt-tg-token" value={config.telegram.bot_token} set={config.telegram.bot_token_set}
                placeholder="123456:ABC-DEF…" onChange={(v) => setChannel("telegram", { bot_token: v })} /></div>
            <div className="field"><label htmlFor="nt-tg-chat">Chat ID</label>
              <input id="nt-tg-chat" className="input" value={config.telegram.chat_id} placeholder="e.g. 123456789"
                onChange={(e) => setChannel("telegram", { chat_id: e.target.value })} /></div>
          </>
        );
      case "slack":
        return (
          <div className="field"><label htmlFor="nt-slack-url">Incoming webhook URL</label>
            <SecretInput id="nt-slack-url" value={config.slack.webhook_url} set={config.slack.webhook_url_set}
              placeholder="https://hooks.slack.com/services/…" onChange={(v) => setChannel("slack", { webhook_url: v })} /></div>
        );
      case "ntfy":
        return (
          <>
            <div className="form-grid">
              <div className="field"><label htmlFor="nt-ntfy-server">Server</label>
                <input id="nt-ntfy-server" className="input" value={config.ntfy.server} placeholder="https://ntfy.sh"
                  onChange={(e) => setChannel("ntfy", { server: e.target.value })} /></div>
              <div className="field"><label htmlFor="nt-ntfy-priority">Priority</label>
                <select id="nt-ntfy-priority" className="select" value={config.ntfy.priority}
                  onChange={(e) => setChannel("ntfy", { priority: e.target.value })}>
                  {["min", "low", "default", "high", "urgent"].map((p) => <option key={p} value={p}>{p}</option>)}
                </select></div>
            </div>
            <div className="field"><label htmlFor="nt-ntfy-topic">Topic</label>
              <input id="nt-ntfy-topic" className="input" value={config.ntfy.topic} placeholder="my-noc-alerts"
                onChange={(e) => setChannel("ntfy", { topic: e.target.value })} /></div>
          </>
        );
      case "email":
        return (
          <>
            <div className="form-grid">
              <div className="field"><label htmlFor="nt-em-host">SMTP host</label>
                <input id="nt-em-host" className="input" value={config.email.host} placeholder="smtp.gmail.com"
                  onChange={(e) => setChannel("email", { host: e.target.value })} /></div>
              <div className="field"><label htmlFor="nt-em-port">Port</label>
                <input id="nt-em-port" className="input" type="number" value={config.email.port}
                  onChange={(e) => setChannel("email", { port: Number(e.target.value) })} /></div>
            </div>
            <div className="form-grid">
              <div className="field"><label htmlFor="nt-em-user">Username</label>
                <input id="nt-em-user" className="input" value={config.email.username} placeholder="you@example.com"
                  onChange={(e) => setChannel("email", { username: e.target.value })} /></div>
              <div className="field"><label htmlFor="nt-em-to">Send to</label>
                <input id="nt-em-to" className="input" value={config.email.to} placeholder="alerts@example.com"
                  onChange={(e) => setChannel("email", { to: e.target.value })} /></div>
            </div>
            <div className="field"><label htmlFor="nt-em-pass">Password</label>
              <SecretInput id="nt-em-pass" value={config.email.password} set={config.email.password_set}
                placeholder="app password" onChange={(v) => setChannel("email", { password: v })} /></div>
            <label className="nt-check">
              <input type="checkbox" checked={config.email.use_tls} onChange={(e) => setChannel("email", { use_tls: e.target.checked })} />
              Use STARTTLS
            </label>
          </>
        );
      case "webhook":
        return (
          <div className="field"><label htmlFor="nt-wh-url">Endpoint URL</label>
            <SecretInput id="nt-wh-url" value={config.webhook.url} set={config.webhook.url_set}
              placeholder="https://example.com/hook" onChange={(v) => setChannel("webhook", { url: v })} /></div>
        );
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal nt-modal" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label="Notifications">
        <div className="modal-head">
          <div className="mh-left">
            <span className="mh-ico nt-mh-ico"><Icon name="bell-ring" size={19} /></span>
            <div>
              <h2>Notifications</h2>
              <div className="mh-sub">Alert delivery — reach yourself on every channel</div>
            </div>
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" size={18} /></button>
        </div>

        <div className="modal-body">
          {error && <div className="error-banner"><Icon name="alert-triangle" size={18} />{error}</div>}

          {loading || !config ? (
            <div className="nt-loading">
              <div className="skeleton sk-nt-master" />
              <div className="nt-channels">
                {Array.from({ length: 4 }).map((_, i) => <div key={i} className="skeleton sk-nt-card" />)}
              </div>
            </div>
          ) : (
            <>
              <div className="nt-master">
                <div className="nt-master-item">
                  <span className="ntm-ico power"><Icon name="power" size={17} /></span>
                  <div className="ntm-text"><span className="ntm-title">Delivery enabled</span>
                    <span className="ntm-sub">{enabledCount} channel{enabledCount === 1 ? "" : "s"} active</span></div>
                  <Switch checked={config.enabled} onChange={(v) => setConfig((c) => (c ? { ...c, enabled: v } : c))} label="Master delivery switch" />
                </div>
                <div className="nt-master-item">
                  <span className="ntm-ico recovery"><Icon name="undo" size={17} /></span>
                  <div className="ntm-text"><span className="ntm-title">Notify on recovery</span>
                    <span className="ntm-sub">Also message when a target comes back</span></div>
                  <Switch checked={config.notify_on_recovery} onChange={(v) => setConfig((c) => (c ? { ...c, notify_on_recovery: v } : c))} label="Notify on recovery" />
                </div>
                <div className="nt-master-item">
                  <span className="ntm-ico browser"><Icon name="bell" size={17} /></span>
                  <div className="ntm-text"><span className="ntm-title">Desktop alerts</span>
                    <span className="ntm-sub">
                      {browser.permission === "unsupported" ? "Not supported in this browser"
                        : browser.permission === "denied" ? "Permission denied in browser settings"
                        : "Browser pop-ups while this tab is open"}
                    </span></div>
                  <Switch checked={browser.enabled && browser.permission === "granted"} disabled={browser.permission === "unsupported"}
                    onChange={toggleBrowser} label="Desktop notifications" />
                </div>
              </div>

              <div className="nt-section-head">
                <h3><Icon name="send" size={16} />Delivery channels</h3>
                <span className="nt-hint">Enable a channel, fill it in, then send a test.</span>
              </div>

              <div className="nt-channels">
                {CHANNEL_META.map((m) => {
                  const c = config[m.id];
                  const configured = isConfigured(m.id, config);
                  const status = c.enabled && configured ? "active" : configured ? "ready" : "setup";
                  const result = results[m.id];
                  return (
                    <div key={m.id} className={`nt-card c-${m.id} ${c.enabled ? "on" : ""}`}>
                      <div className="nt-card-head">
                        <span className="nt-ico"><Icon name={m.icon} size={18} /></span>
                        <div className="nt-id">
                          <span className="nt-name">{m.name}</span>
                          <span className="nt-tagline">{m.tagline}</span>
                        </div>
                        <Switch checked={c.enabled} onChange={(v) => setChannel(m.id, { enabled: v })} label={`Enable ${m.name}`} />
                      </div>
                      <div className="nt-card-body">
                        <span className={`nt-status ${status}`}>
                          <span className="dot" />{status === "active" ? "Active" : status === "ready" ? "Ready" : "Setup needed"}
                        </span>
                        {renderFields(m.id)}
                      </div>
                      <div className="nt-card-foot">
                        <button className="btn small ghost" disabled={busy || testing !== null}
                          title="Saves all notification settings before sending this channel's test"
                          onClick={() => runTest(m.id)}>
                          <Icon name={testing === m.id ? "refresh" : "send"} size={14} />
                          {testing === m.id ? "Sending…" : "Save & send test"}
                        </button>
                        {result && (
                          <span className={`nt-test-result ${result.ok ? "ok" : "fail"}`} title={result.detail}>
                            <Icon name={result.ok ? "check-circle" : "alert-triangle"} size={14} />
                            {result.ok ? "Delivered" : result.detail}
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="nt-section-head">
                <h3><Icon name="activity" size={16} />Delivery log</h3>
                <button className="btn small ghost" onClick={() => load(false)}><Icon name="refresh" size={14} />Refresh</button>
              </div>
              <div className="nt-log">
                {log.length === 0 ? (
                  <div className="nt-log-empty"><Icon name="shield-check" size={20} />No deliveries yet — enable a channel and send a test.</div>
                ) : log.map((e) => (
                  <div key={e.id} className={`nt-log-row ${e.ok ? "ok" : "fail"}`}>
                    <span className={`nt-log-badge ${e.ok ? "ok" : "fail"}`}>
                      <Icon name={e.ok ? "check" : "x"} size={12} />
                    </span>
                    <span className="nt-log-channel">{e.channel}</span>
                    <span className="nt-log-msg" title={e.message}>{e.message}</span>
                    <span className="nt-log-meta">{e.kind}{e.target && e.target !== "test" ? ` · ${e.target}` : ""}</span>
                    {!e.ok && <span className="nt-log-detail" title={e.detail}>{e.detail}</span>}
                    <span className="nt-log-time">{fmtTime(e.ts)}</span>
                  </div>
                ))}
              </div>

              <div className="nt-actions">
                <button className="btn success" disabled={busy} onClick={() => save(false)}>
                  <Icon name="check" size={16} />{busy ? "Saving…" : "Save settings"}
                </button>
                <p className="hint-text"><Icon name="key" size={14} />Secrets are stored locally and never shown again after saving.</p>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}