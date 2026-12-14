"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import type { BandwidthResponse } from "@/lib/api";
import Icon from "@/components/Icon";

const IN = "var(--chart-primary)";
const OUT = "var(--chart-secondary)";

function fmtTime(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function fmtBps(v: number | null | undefined): string {
  if (v == null) return "—";
  if (v >= 1e9) return `${(v / 1e9).toFixed(2)} Gbps`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(2)} Mbps`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(1)} Kbps`;
  return `${v.toFixed(0)} bps`;
}

function pickScale(max: number): { div: number; unit: string } {
  if (max >= 1e9) return { div: 1e9, unit: "Gbps" };
  if (max >= 1e6) return { div: 1e6, unit: "Mbps" };
  if (max >= 1e3) return { div: 1e3, unit: "Kbps" };
  return { div: 1, unit: "bps" };
}

interface TipEntry { dataKey?: string | number; name?: string; value?: number | string; color?: string }
function BwTooltip({ active, payload, label, unit }: { active?: boolean; payload?: TipEntry[]; label?: string; unit: string }) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="ctip">
      <div className="t">{label}</div>
      {payload.map((p) => (
        <div className="r" key={String(p.dataKey)}>
          <span className="sw" style={{ background: p.color }} />
          <span>{p.name}</span>
          <span className="v">{typeof p.value === "number" ? p.value.toFixed(2) : p.value} {unit}</span>
        </div>
      ))}
    </div>
  );
}

export default function BandwidthChart({ bandwidth }: { bandwidth: BandwidthResponse | null }) {
  const interfaces = bandwidth?.interfaces ?? [];
  const [sel, setSel] = useState<number | null>(null);

  useEffect(() => {
    if (interfaces.length === 0) { setSel(null); return; }
    setSel((cur) => {
      if (cur != null && interfaces.some((i) => i.index === cur)) return cur;
      const up = interfaces.find((i) => i.oper_status === "up");
      return (up ?? interfaces[0]).index;
    });
  }, [interfaces]);

  const active = interfaces.find((i) => i.index === sel) ?? null;

  const { data, scale, latest } = useMemo(() => {
    const pts = active?.points ?? [];
    let max = 0;
    for (const p of pts) max = Math.max(max, p.in_bps ?? 0, p.out_bps ?? 0);
    const sc = pickScale(max);
    const rows = pts.map((p) => ({
      time: fmtTime(p.ts),
      in: p.in_bps != null ? p.in_bps / sc.div : undefined,
      out: p.out_bps != null ? p.out_bps / sc.div : undefined,
    }));
    const last = pts[pts.length - 1];
    return { data: rows, scale: sc, latest: last };
  }, [active]);

  if (interfaces.length === 0) {
    return (
      <div className="empty">
        <span className="e-ico"><Icon name="activity" size={22} /></span>
        No bandwidth data yet — throughput appears after two SNMP polls.
      </div>
    );
  }

  return (
    <div className="bw">
      <div className="bw-ifaces">
        {interfaces.map((i) => (
          <button
            key={i.index}
            className={`bw-chip${i.index === sel ? " on" : ""}`}
            onClick={() => setSel(i.index)}
            title={`${i.name} · ${i.oper_status}`}
          >
            <span className={`bw-dot ${i.oper_status}`} />
            {i.name}
          </button>
        ))}
      </div>

      {data.length === 0 ? (
        <div className="empty">
          <span className="e-ico"><Icon name="activity" size={22} /></span>
          Waiting for a second poll of {active?.name ?? "this interface"}…
        </div>
      ) : (
        <>
          <div className="chart-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data} margin={{ top: 10, right: 14, left: -6, bottom: 0 }}>
                <defs>
                  <linearGradient id="gBwIn" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={IN} stopOpacity={0.45} />
                    <stop offset="100%" stopColor={IN} stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gBwOut" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={OUT} stopOpacity={0.4} />
                    <stop offset="100%" stopColor={OUT} stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="var(--stroke-2)" strokeDasharray="4 6" vertical={false} />
                <XAxis dataKey="time" tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={44} dy={8} />
                <YAxis tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} unit={` ${scale.unit}`} width={64} domain={[0, "auto"]} />
                <Tooltip content={<BwTooltip unit={scale.unit} />} cursor={{ stroke: "var(--stroke)", strokeWidth: 1 }} />
                <Area type="monotone" dataKey="in" name="In" stroke={IN} fill="url(#gBwIn)" strokeWidth={2.2} dot={false} activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--bg-0)" }} />
                <Area type="monotone" dataKey="out" name="Out" stroke={OUT} fill="url(#gBwOut)" strokeWidth={2.2} dot={false} activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--bg-0)" }} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
          <div className="legend">
            <span className="li"><span className="sw" style={{ background: IN, color: IN }} />In · {fmtBps(latest?.in_bps)}</span>
            <span className="li"><span className="sw" style={{ background: OUT, color: OUT }} />Out · {fmtBps(latest?.out_bps)}</span>
            <span className="li" style={{ marginLeft: "auto" }}><Icon name="clock" size={13} />{data.length} points</span>
          </div>
        </>
      )}
    </div>
  );
}