"use client";

import type { IloExtra, Target } from "@/lib/api";
import Icon from "@/components/Icon";

interface Row { label: string; value: string; mono?: boolean }

function rowsFor(x: IloExtra): Row[] {
  const rows: Row[] = [];
  const add = (label: string, value: string | null | undefined, mono = false) => {
    if (value) rows.push({ label, value, mono });
  };
  const cpu = [
    x.cpu_count != null ? `${x.cpu_count} socket${x.cpu_count === 1 ? "" : "s"}` : null,
    x.cpu_core_count != null ? `${x.cpu_core_count} cores` : null,
    x.cpu_thread_count != null ? `${x.cpu_thread_count} threads` : null,
  ].filter(Boolean).join(" · ");
  const fans = [
    x.fan_count != null ? `${x.healthy_fan_count ?? "?"}/${x.fan_count} healthy` : null,
    x.max_fan_percent != null ? `${x.max_fan_percent.toFixed(0)}% max` : null,
  ].filter(Boolean).join(" · ");
  const power = x.power_watts != null
    ? `${x.power_watts.toFixed(0)} W${x.power_source === "power_supplies" ? " · sum of power supplies" : ""}`
    : null;

  add("Health", x.health?.toUpperCase());
  add("Health rollup", x.health_rollup && x.health_rollup !== x.health ? x.health_rollup.toUpperCase() : null);
  add("Power state", x.power_state);
  add("Hostname", x.hostname, true);
  add("System model", x.system_model);
  add("Serial number", x.serial_number, true);
  add("SKU", x.sku, true);
  add("iLO model", x.ilo_model);
  add("iLO firmware", x.ilo_firmware, true);
  add("CPU", x.cpu_model);
  add("CPU inventory", cpu);
  add("CPU speed", x.cpu_max_speed_mhz != null ? `${(x.cpu_max_speed_mhz / 1000).toFixed(1)} GHz max` : null);
  add("Memory", x.memory_total_gib != null ? `${x.memory_total_gib.toFixed(0)} GiB` : null);
  add("Host OS", [x.host_os, x.host_os_version].filter(Boolean).join(" ") || null);
  add("Max temperature", x.max_temperature_c != null ? `${x.max_temperature_c.toFixed(0)} °C` : null);
  add("Inlet temperature", x.inlet_temperature_c != null ? `${x.inlet_temperature_c.toFixed(0)} °C` : null);
  add("Fans", fans);
  add("Power draw", power);
  add("Power supply capacity", x.power_capacity_watts != null ? `${x.power_capacity_watts.toFixed(0)} W` : null);
  add("Redfish", x.redfish_version, true);
  return rows;
}

export default function IloFacts({ target }: { target: Target }) {
  const x = target.latest?.extra as IloExtra | null | undefined;
  if (!x) return null;

  const rows = rowsFor(x);
  const problem = x.error ? (
    <p className="form-problem ilo-facts-error">
      <Icon name="alert-triangle" size={15} />
      <span>
        <span className="err-kind">{x.error_kind ?? "error"}</span>
        {x.error}
        {x.hint ? <><br />{x.hint}</> : null}
      </span>
    </p>
  ) : null;
  const critical = !x.error && (x.health === "critical" || x.health_rollup === "critical") ? (
    <p className="ilo-health-critical">
      <Icon name="alert-triangle" size={15} />
      iLO is reachable, but server hardware health is critical.
    </p>
  ) : null;

  if (rows.length === 0 && !problem) return null;

  return (
    <div className="ilo-facts">
      <div className="ilo-facts-head">
        <Icon name="server" size={14} />
        HPE iLO
        <span className="ilo-facts-src">{x.mode === "mock" ? "simulated" : x.mode === "snmp" ? `SNMP · ${target.address}` : target.address}</span>
      </div>
      {critical}
      {problem}
      {(x.warnings?.length ?? 0) > 0 && (
        <div className="ilo-warnings">
          {x.warnings?.map((warning) => (
            <p key={warning}><Icon name="info" size={13} />{warning}</p>
          ))}
        </div>
      )}
      {rows.length > 0 && (
        <div className="ilo-detail-grid">
          {rows.map((row) => (
            <span key={row.label}>
              <em>{row.label}</em>
              <b className={row.mono ? "mono" : undefined} title={row.value}>{row.value}</b>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
