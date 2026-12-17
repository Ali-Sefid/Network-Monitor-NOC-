"use client";

import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import type { IloExtra, Sample, TargetType } from "@/lib/api";
import Icon from "@/components/Icon";

function fmtTime(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

interface TipEntry { dataKey?: string | number; name?: string; value?: number | string; color?: string; stroke?: string }
interface TipProps { active?: boolean; payload?: TipEntry[]; label?: string; unit?: string }

function GlassTooltip({ active, payload, label, unit }: TipProps) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="ctip">
      <div className="t">{label}</div>
      {payload.map((p) => (
        <div className="r" key={String(p.dataKey)}>
          <span className="sw" style={{ background: p.color || p.stroke }} />
          <span>{p.name}</span>
          <span className="v">{typeof p.value === "number" ? p.value.toFixed(1) : p.value}{p.dataKey === "power" ? " W" : p.dataKey === "temperature" ? " °C" : unit}</span>
        </div>
      ))}
    </div>
  );
}

const HUES = { latency: "var(--chart-primary)", cpu: "var(--chart-cpu)", mem: "var(--chart-secondary)", temperature: "var(--chart-temperature)", power: "var(--chart-primary)" };

export default function HistoryChart({ samples, type }: { samples: Sample[]; type: TargetType }) {
  if (samples.length === 0) {
    return (
      <div className="empty">
        <span className="e-ico"><Icon name="activity" size={22} /></span>
        No history yet — waiting for the first samples…
      </div>
    );
  }

  const data = samples.map((s) => {
    const extra = s.extra as IloExtra | null | undefined;
    return {
      time: fmtTime(s.ts),
      latency: s.latency_ms ?? undefined,
      cpu: s.cpu ?? undefined,
      mem: s.mem ?? undefined,
      temperature: extra?.max_temperature_c ?? undefined,
      power: extra?.power_watts ?? undefined,
    };
  });

  const isHost = type === "host" || type === "snmp" || type === "vmware";
  const isIlo = type === "ilo";
  const gaps = isIlo && data.some((point) => point.temperature == null || point.power == null);
  if (isIlo && data.every((point) => point.temperature == null && point.power == null)) {
    return <div className="empty">
      <span className="e-ico"><Icon name="activity" size={22} /></span>
      No temperature or power readings in this time window.
    </div>;
  }
  const unit = isHost ? "%" : "ms";

  return (
    <div>
      <div className="chart-wrap">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 10, right: 14, left: -6, bottom: 0 }}>
            <defs>
              <linearGradient id="gLat" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={HUES.latency} stopOpacity={0.45} />
                <stop offset="100%" stopColor={HUES.latency} stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gCpu" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={HUES.cpu} stopOpacity={0.42} />
                <stop offset="100%" stopColor={HUES.cpu} stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gMem" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={HUES.mem} stopOpacity={0.3} />
                <stop offset="100%" stopColor={HUES.mem} stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gTemp" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={HUES.temperature} stopOpacity={0.38} />
                <stop offset="100%" stopColor={HUES.temperature} stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gPower" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={HUES.power} stopOpacity={0.3} />
                <stop offset="100%" stopColor={HUES.power} stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="var(--stroke-2)" strokeDasharray="4 6" vertical={false} />
            <XAxis dataKey="time" tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={44} dy={8} />
            {isIlo && <YAxis yAxisId="temperature" tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} unit="°C" width={46} domain={[0, "auto"]} />}
            {isIlo && <YAxis yAxisId="power" orientation="right" tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} unit="W" width={52} domain={[0, "auto"]} />}
            {!isIlo && <YAxis tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} unit={unit} width={46}
              domain={isHost ? [0, 100] : [0, "auto"]} />}
            <Tooltip content={<GlassTooltip unit={unit} />} cursor={{ stroke: "var(--stroke)", strokeWidth: 1 }} />
            {/* Flat children: recharts 2.15's memoized child scan drops graphical
                items wrapped in a Fragment when another chart renders in the same pass. */}
            {isHost && <Area type="monotone" dataKey="cpu" name="CPU" stroke={HUES.cpu} fill="url(#gCpu)" strokeWidth={2.2} dot={false} activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--bg-0)" }} />}
            {isHost && <Area type="monotone" dataKey="mem" name="Memory" stroke={HUES.mem} fill="url(#gMem)" strokeWidth={2.2} dot={false} activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--bg-0)" }} />}
            {isIlo && <Area yAxisId="temperature" type="monotone" dataKey="temperature" name="Max temperature" stroke={HUES.temperature} fill="url(#gTemp)" strokeWidth={2.2} dot={gaps || data.length === 1 ? { r: 2 } : false} activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--bg-0)" }} />}
            {isIlo && <Area yAxisId="power" type="monotone" dataKey="power" name="Power draw" stroke={HUES.power} fill="url(#gPower)" strokeWidth={2.2} dot={gaps || data.length === 1 ? { r: 2 } : false} activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--bg-0)" }} />}
            {!isHost && !isIlo && <Area type="monotone" dataKey="latency" name="Latency" stroke={HUES.latency} fill="url(#gLat)" strokeWidth={2.4} dot={false} activeDot={{ r: 4.5, strokeWidth: 2, stroke: "var(--bg-0)" }} />}
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <div className="legend">
        {isIlo ? (
          <>
            <span className="li"><span className="sw" style={{ background: HUES.temperature, color: HUES.temperature }} />Max temperature °C</span>
            <span className="li"><span className="sw" style={{ background: HUES.power, color: HUES.power }} />Power draw W</span>
          </>
        ) : isHost ? (
          <>
            <span className="li"><span className="sw" style={{ background: HUES.cpu, color: HUES.cpu }} />CPU %</span>
            <span className="li"><span className="sw" style={{ background: HUES.mem, color: HUES.mem }} />Memory %</span>
          </>
        ) : (
          <span className="li"><span className="sw" style={{ background: HUES.latency, color: HUES.latency }} />Latency (ms)</span>
        )}
        <span className="li" style={{ marginLeft: "auto" }}><Icon name="clock" size={13} />{samples.length} samples</span>
      </div>
    </div>
  );
}
