import { useEffect, useState } from "react";
import type { IloExtra, ServiceExtra, SnmpExtra, Target, VmwareExtra } from "@/lib/api";
import Icon, { TYPE_ICON } from "@/components/Icon";
import { vmwareSample, type TargetGroup } from "@/lib/target-groups";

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
  const extra = t.latest?.extra as (SnmpExtra | IloExtra | VmwareExtra | null | undefined);
  return extra?.error ? extra : null;
}

function hypervisorDetail(t: Target): string | null {
  if (t.type !== "vmware") return null;
  const extra = vmwareSample(t);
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
    <span className={`gauge ${pct == null ? "empty" : ""}`} title={pct == null ? "No CPU reading" : `CPU ${Math.round(clamped)}%`}>
      <svg width="56" height="56" viewBox="0 0 56 56">
        <circle className="track" cx="28" cy="28" r={r} fill="none" strokeWidth="5" />
        {pct != null && (
          <circle className="val" cx="28" cy="28" r={r} fill="none" strokeWidth="5"
            strokeDasharray={c} strokeDashoffset={c * (1 - clamped / 100)} />
        )}
      </svg>
      <span className="gtxt">{pct == null ? "—" : `${Math.round(clamped)}%`}</span>
    </span>
  );
}

function Signal({ up, latency }: { up: boolean; latency: number | null }) {
  const lit = !up ? 0 : latency == null ? 3 : latency < 50 ? 5 : latency < 120 ? 4 : latency < 250 ? 3 : latency < 500 ? 2 : 1;
  const heights = [9, 14, 19, 24, 29];
  return (
    <span className={`signal ${up ? "" : "down"}`} title={up ? "Signal quality (from latency)" : "No signal"}>
      {heights.map((h, i) => (
        <span key={i} style={{ height: h, opacity: i < lit ? 0.9 : 0.18 }} />
      ))}
    </span>
  );
}

export default function TargetCard({
  group, vms, selected, onSelect, expandVms, index = 0,
}: {
  group: TargetGroup; vms: Target[]; selected: string | null; onSelect: (target: Target) => void;
  expandVms: boolean; index?: number;
}) {
  const { target, name, address } = group;
  const s = target?.latest;
  const status = target?.paused ? "paused" : !s ? "unknown" : s.up ? "up" : "down";
  const type = target?.type ?? "vmware";
  const metric = target ? primaryMetric(target) : null;
  const failure = target && !target.paused ? pollFailure(target) : null;
  const detail = target && (iloDetail(target) ?? hypervisorDetail(target) ?? snmpDetail(target) ?? serviceDetail(target));
  const isGauge = type === "host" || type === "snmp" || type === "vmware";
  const hostSelected = target?.name === selected;
  const childSelected = vms.some((vm) => vm.name === selected);
  const heading = (
    <span className="head">
      <span className="type-ico"><Icon name={type === "vmware" ? "server" : TYPE_ICON[type]} size={19} /></span>
      <span className="id">
        <span className="name" title={name}>{name}</span>
        <span className="addr">{address}</span>
      </span>
      {target && <span className={`badge ${status}`}><span className="bdot" />{status}</span>}
    </span>
  );

  return (
    <article className={`card t-${type} reveal ${hostSelected || childSelected ? "selected" : ""}`}
      style={{ animationDelay: `${Math.min(index, 12) * 55}ms` }}>
      {target ? (
        <button type="button" className="card-summary" aria-pressed={hostSelected}
          aria-controls="selected-target-details" onClick={() => onSelect(target)}>
          {heading}
          <span className="body">
            <span className="metric">{metric?.value}<small>{metric?.unit}</small></span>
            {!target.paused && (isGauge ? <Gauge pct={failure ? null : s?.cpu ?? null} />
              : <Signal up={status === "up"} latency={s?.latency_ms ?? null} />)}
          </span>
          <span className="detail">
            {failure ? (
              <span className="dtext err" title={failure.hint ? `${failure.error}\n${failure.hint}` : failure.error}>
                <Icon name="alert-triangle" size={13} />
                <span className="err-kind">{failure.error_kind ?? "error"}</span>
                {failure.error}
              </span>
            ) : <span className="dtext">{target.paused ? "Scheduled checks paused" : detail ?? `${type} monitor`}</span>}
            <span className="cta">history <Icon name="arrow-right" size={13} /></span>
          </span>
        </button>
      ) : <>{heading}<p className="hint vm-host-hint">Host monitoring is off</p></>}
      {vms.length > 0 && (
        <VmList vms={vms} total={group.vms.length} selected={selected} onSelect={onSelect}
          reveal={expandVms || hostSelected || childSelected} />
      )}
    </article>
  );
}

function VmList({ vms, total, selected, onSelect, reveal }: {
  vms: Target[]; total: number; selected: string | null; onSelect: (target: Target) => void; reveal: boolean;
}) {
  const [open, setOpen] = useState(reveal || vms.length <= 3);
  useEffect(() => { if (reveal) setOpen(true); }, [reveal]);

  return <details className="card-vms" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>
      <span>Virtual machines</span>
      <span className="vm-count">{vms.length === total ? total : `${vms.length} of ${total}`}</span>
    </summary>
    {open && <ul className="card-vm-list">
      {vms.map((vm) => {
        const reading = vmwareSample(vm);
        const power = reading?.power_state;
        const tone = vm.paused ? "paused" : !vm.latest ? "unknown" : vm.latest.up ? "up" : "down";
        const condition = vm.paused ? "Paused" : power === "poweredOn" ? "Powered on" : power === "poweredOff" ? "Powered off"
          : power === "suspended" ? "Suspended" : vm.latest ? (vm.latest.up ? "Up" : "Unavailable") : "Awaiting sample";
        return <li key={vm.name}>
          <button type="button" className="card-vm" onClick={() => onSelect(vm)} aria-pressed={vm.name === selected}
            aria-controls="selected-target-details">
            <span className="card-vm-head">
              <span className="card-vm-name" title={vm.name}>{vm.name}</span>
              <span className={`badge ${tone}`}>{condition}</span>
            </span>
            <span className="card-vm-stats">
              <span>CPU <strong>{vm.latest?.cpu != null ? `${vm.latest.cpu.toFixed(0)}%` : "—"}</strong></span>
              <span>Memory <strong>{vm.latest?.mem != null ? `${vm.latest.mem.toFixed(0)}%` : "—"}</strong></span>
              {reading?.ip && <span>{reading.ip}</span>}
            </span>
          </button>
        </li>;
      })}
    </ul>}
  </details>;
}
