"use client";

import type { Target, VmwareExtra } from "@/lib/api";
import Icon from "@/components/Icon";

function fmtMem(mb: number | null | undefined): string | null {
  if (mb == null) return null;
  if (mb < 1024) return `${Math.round(mb)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(gb >= 10 ? 0 : 1)} GB`;
}

function fmtUptime(sec: number | null | undefined): string | null {
  if (sec == null) return null;
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${Math.floor((sec % 3600) / 60)}m`;
  return `${Math.floor(sec / 60)}m`;
}

/** vSphere reports "poweredOn"; the dashboard only needs the opposite emphasis. */
function powerLabel(state?: string): string | null {
  if (!state) return null;
  if (state === "poweredOn") return "on";
  if (state === "poweredOff") return "off";
  return state.replace(/^powered/, "");
}

function toolsLabel(x: VmwareExtra): string | null {
  if (!x.tools_running && !x.tools_status) return null;
  const base = x.tools_running || x.tools_status || "";
  // vSphere reports a healthy guest as "guestToolsRunning" — the same rule the backend
  // uses to decide whether to warn about stale CPU and memory figures.
  if (x.tools_warning) return `${base} — ${x.tools_warning}`;
  if (!x.tools_running) return base;
  return x.tools_running === "guestToolsRunning" ? "VMware Tools running" : base;
}

function pressure(x: VmwareExtra): string | null {
  const parts: string[] = [];
  if (x.ballooned_mb) parts.push(`ballooned ${fmtMem(x.ballooned_mb)}`);
  if (x.swapped_mb) parts.push(`swapped ${fmtMem(x.swapped_mb)}`);
  if (x.compressed_mb) parts.push(`compressed ${fmtMem(x.compressed_mb)}`);
  return parts.length ? parts.join(" · ") : null;
}

interface Row { label: string; value: string; mono?: boolean }

function rowsFor(x: VmwareExtra): Row[] {
  const add = (rows: Row[], label: string, value: string | null | undefined, mono?: boolean) => {
    if (value) rows.push({ label, value, mono });
  };
  const rows: Row[] = [];
  if (x.kind === "host") {
    add(rows, "Version", [x.version, x.build && `build ${x.build}`].filter(Boolean).join(" · "));
    add(rows, "Model", x.model);
    add(rows, "State", [x.connection_state, x.maintenance ? "maintenance" : ""].filter(Boolean).join(" · "));
    add(rows, "CPU", x.cpu_cores != null
      ? `${x.cpu_cores} cores × ${x.cpu_mhz ?? "?"} MHz` : null);
    add(rows, "CPU used", x.cpu_usage_ghz != null
      ? `${x.cpu_usage_ghz.toFixed(2)} GHz${x.cpu_capacity_ghz ? ` of ${x.cpu_capacity_ghz.toFixed(1)} GHz` : ""}`
      : null);
    add(rows, "Memory used", x.mem_usage_mb != null
      ? `${fmtMem(x.mem_usage_mb)}${x.mem_total_mb ? ` of ${fmtMem(x.mem_total_mb)}` : ""}` : null);
    add(rows, "Guest VMs", x.vm_count != null ? `${x.vm_count}` : null);
    // A host that balloons is overcommitted; the VM branch shows the same signal.
    add(rows, "Pressure", pressure(x));
    add(rows, "Uptime", fmtUptime(x.uptime_seconds));
  } else {
    add(rows, "vSphere name", x.vm_name);
    add(rows, "Runs on", x.host || x.hypervisor);
    add(rows, "Power", powerLabel(x.power_state));
    add(rows, "Guest OS", x.guest_os);
    add(rows, "Tools", toolsLabel(x));
    add(rows, "IP", x.ip || (x.ips ?? []).join(", "));
    add(rows, "Hostname", x.guest_hostname);
    add(rows, "vCPU", x.cpu_cores != null
      ? `${x.cpu_cores}${x.cpu_usage_mhz != null ? ` · ${Math.round(x.cpu_usage_mhz)} MHz used` : ""}` : null);
    add(rows, "Memory", x.mem_mb != null
      ? `${fmtMem(x.mem_mb)}${x.mem_pct != null ? ` · ${x.mem_pct.toFixed(0)}% used` : ""}` : null);
    add(rows, "Pressure", pressure(x));
    add(rows, "Datastore", x.datastore);
    // A powered-off VM reports uptime 0, which is not the same thing as "up 0m".
    if (x.power_state === "poweredOn") add(rows, "Uptime", fmtUptime(x.uptime_seconds));
  }
  add(rows, "Managed object", x.moid, true);
  return rows;
}

export default function HypervisorFacts({ target }: { target: Target }) {
  const x = target.latest?.extra as VmwareExtra | undefined;
  if (!x) return null;

  const rows = rowsFor(x);
  const problem = x.error ? (
    <p className={`form-problem${rows.length ? " hv-facts-err" : ""}`}>
      <Icon name="alert-triangle" size={15} />
      <span>
        <span className="err-kind">{x.error_kind ?? "error"}</span>
        {x.error}
        {x.hint ? <><br />{x.hint}</> : null}
      </span>
    </p>
  ) : null;

  // A powered-off VM still knows what it is: the banner explains the outage, the facts
  // explain the machine. Only a read that produced nothing shows the banner alone.
  if (rows.length === 0) {
    if (!problem) return null;
    return <div className="hv-facts">{problem}</div>;
  }

  return (
    <div className="hv-facts">
      <div className="hv-facts-head">
        <Icon name="box" size={14} />
        {x.kind === "host" ? "Hypervisor" : "Virtual machine"}
        <span className="hv-facts-src">{x.mode === "mock" ? "simulated inventory" : target.address}</span>
      </div>
      {problem}
      <div className="hv-detail-grid">
        {rows.map((r) => (
          <span key={r.label}>
            <em>{r.label}</em>
            <b className={r.mono ? "mono" : undefined} title={r.value}>{r.value}</b>
          </span>
        ))}
      </div>
    </div>
  );
}
