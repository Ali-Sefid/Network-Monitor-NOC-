import type { IloExtra, ServiceExtra, SnmpExtra, Target, VmwareExtra } from "@/lib/api";
import Icon, { TYPE_ICON } from "@/components/Icon";

function primaryMetric(t: Target): { value: string; unit: string } {
  const s = t.latest;
  if (!s) return { value: "—", unit: "" };
  if (t.type === "host" || t.type === "snmp" || t.type === "vmware") return { value: s.cpu?.toFixed(0) ?? "—", unit: "% CPU" };
  if (t.type === "ilo") {
    const extra = s.extra as IloExtra | null | undefined;
    if (extra?.power_watts != null) return { value: extra.power_watts.toFixed(0), unit: "W" };
    if (extra?.max_temperature_c != null) return { value: extra.max_temperature_c.toFixed(0), unit: "°C" };
  }
  if (t.type === "http") return { value: s.status_code?.toString() ?? "—", unit: s.latency_ms ? `${s.latency_ms.toFixed(0)}ms` : "" };
  return { value: s.latency_ms?.toFixed(1) ?? "—", unit: "ms" };
}

function fmtUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function snmpDetail(t: Target): string | null {
  const extra = t.latest?.extra as SnmpExtra | null | undefined;
  if (t.type !== "snmp" || !extra || extra.error) return null;
  const ports = extra.interfaces ?? [];
  const up = ports.filter((p) => p.oper_status === "up").length;
  const uptime = extra.uptime_seconds != null ? `up ${fmtUptime(extra.uptime_seconds)}` : "";
  return [uptime, `${up}/${ports.length} ports up`].filter(Boolean).join(" · ");
}

/** A failed poll always says why — the same rule SNMP and hypervisor targets follow. */
function pollFailure(t: Target): SnmpExtra | VmwareExtra | IloExtra | null {
  const extra = t.latest?.extra as (SnmpExtra | VmwareExtra | IloExtra | null | undefined);
  return extra?.error ? extra : null;
}

function hypervisorDetail(t: Target): string | null {
  if (t.type !== "vmware") return null;
  const extra = t.latest?.extra as VmwareExtra | null | undefined;
  if (!extra || extra.error) return null;
  if (extra.kind === "host") {
    const vms = extra.vm_count != null ? `${extra.vm_count} VMs` : "";
    return [extra.hypervisor || t.address, vms, extra.maintenance ? "maintenance" : ""].filter(Boolean).join(" · ");
  }
  const off = extra.power_state && extra.power_state !== "poweredOn" ? extra.power_state : "";
  return [extra.host, extra.ip || off].filter(Boolean).join(" · ") || null;
}

function iloDetail(t: Target): string | null {
  if (t.type !== "ilo") return null;
  const extra = t.latest?.extra as IloExtra | null | undefined;
  if (!extra || extra.error) return null;
  const health = extra.health === "critical" ? "CRITICAL" : extra.health ? extra.health.toUpperCase() : "";
  const power = extra.power_watts != null ? `${extra.power_watts.toFixed(0)} W` : "";
  return [health, extra.power_state, power].filter(Boolean).join(" · ") || extra.system_model || null;
}

function serviceDetail(t: Target): string | null {
  if (t.type !== "service") return null;
  const extra = t.latest?.extra as ServiceExtra | null | undefined;
  return extra?.port != null ? `tcp port ${extra.port}` : null;
}

function Gauge({ pct }: { pct: number | null }) {
  const r = 24;
  const c = 2 * Math.PI * r;
  const clamped = pct == null ? 0 : Math.max(0, Math.min(100, pct));
  return (
    <div className={`gauge ${pct == null ? "empty" : ""}`} title={pct == null ? "No CPU reading" : `CPU ${Math.round(clamped)}%`}>
      <svg width="56" height="56" viewBox="0 0 56 56">
        <circle className="track" cx="28" cy="28" r={r} fill="none" strokeWidth="5" />
        {pct != null && (
          <circle className="val" cx="28" cy="28" r={r} fill="none" strokeWidth="5"
            strokeDasharray={c} strokeDashoffset={c * (1 - clamped / 100)} />
        )}
      </svg>
      <span className="gtxt">{pct == null ? "—" : `${Math.round(clamped)}%`}</span>
    </div>
  );
}

function Signal({ up, latency }: { up: boolean; latency: number | null }) {
  const lit = !up ? 0 : latency == null ? 3 : latency < 50 ? 5 : latency < 120 ? 4 : latency < 250 ? 3 : latency < 500 ? 2 : 1;
  const heights = [9, 14, 19, 24, 29];
  return (
    <div className={`signal ${up ? "" : "down"}`} title={up ? "Signal quality (from latency)" : "No signal"}>
      {heights.map((h, i) => (
        <span key={i} style={{ height: h, opacity: i < lit ? 0.9 : 0.18 }} />
      ))}
    </div>
  );
}

export default function TargetCard({
  target, selected, onSelect, index = 0,
}: { target: Target; selected: boolean; onSelect: () => void; index?: number }) {
  const s = target.latest;
  const status = !s ? "unknown" : s.up ? "up" : "down";
  const metric = primaryMetric(target);
  const failure = pollFailure(target);
  const detail = iloDetail(target) ?? hypervisorDetail(target) ?? snmpDetail(target) ?? serviceDetail(target);
  const isGauge = target.type === "host" || target.type === "snmp" || target.type === "vmware";

  return (
    <div
      className={`card t-${target.type} reveal ${selected ? "selected" : ""}`}
      style={{ animationDelay: `${Math.min(index, 12) * 55}ms` }}
      onClick={onSelect} role="button" tabIndex={0} aria-pressed={selected}
      onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(); } }}
    >
      <div className="head">
        <span className="type-ico"><Icon name={TYPE_ICON[target.type] ?? "activity"} size={19} /></span>
        <div className="id">
          <div className="name">{target.name}</div>
          <div className="addr">{target.address}</div>
        </div>
        <span className={`badge ${status}`}><span className="bdot" />{status}</span>
      </div>

      <div className="body">
        <span className="metric">{metric.value}<small>{metric.unit}</small></span>
        {isGauge
          ? <Gauge pct={failure ? null : s?.cpu ?? null} />
          : <Signal up={status === "up"} latency={s?.latency_ms ?? null} />}
      </div>

      <div className="detail">
        {failure ? (
          <span className="dtext err" title={failure.hint ? `${failure.error}\n${failure.hint}` : failure.error}>
            <Icon name="alert-triangle" size={13} />
            <span className="err-kind">{failure.error_kind ?? "error"}</span>
            {failure.error}
          </span>
        ) : (
          <span className="dtext">{detail ?? `${target.type} monitor`}</span>
        )}
        <span className="cta">history <Icon name="arrow-right" size={13} /></span>
      </div>
    </div>
  );
}