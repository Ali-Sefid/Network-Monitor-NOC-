"use client";

import { useState } from "react";
import type { Alert } from "@/lib/api";
import Icon, { type IconName } from "@/components/Icon";

function fmt(ts: number): string {
  return new Date(ts * 1000).toLocaleString([], {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

function kindIcon(kind: string): IconName {
  if (kind === "down") return "alert-triangle";
  if (kind === "latency") return "gauge";
  return "bell";
}

export default function AlertsPanel({ active, recent }: { active: Alert[]; recent: Alert[] }) {
  const [view, setView] = useState<"active" | "recent">("active");
  const items = view === "active" ? active : recent;

  return (
    <div className="panel reveal" style={{ animationDelay: "120ms" }}>
      <div className="panel-head">
        <div className="left">
          <span className="p-ico" style={{ color: "var(--amber)", background: "rgba(251,191,36,0.12)", borderColor: "rgba(251,191,36,0.26)" }}>
            <Icon name="bell" size={17} />
          </span>
          <h2>Alerts</h2>
        </div>
        <div className="seg" role="group" aria-label="Alert view">
          <button className={view === "active" ? "active" : ""} aria-pressed={view === "active"} onClick={() => setView("active")}>
            Active<span className="cnt">{active.length}</span>
          </button>
          <button className={view === "recent" ? "active" : ""} aria-pressed={view === "recent"} onClick={() => setView("recent")}>
            Recent<span className="cnt">{recent.length}</span>
          </button>
        </div>
      </div>

      {items.length === 0 ? (
        <div className="empty">
          <span className="e-ico" style={{ color: "var(--green)" }}><Icon name="shield-check" size={22} /></span>
          {view === "active" ? "All clear — no active alerts." : "No alerts recorded yet."}
        </div>
      ) : (
        <div className="alerts">
          {items.map((a) => (
            <div key={a.id} className={`alert-item ${a.active ? "active" : ""}`}>
              <div className="msg">{a.message}</div>
              <div className="meta">
                <span className="kind"><Icon name={kindIcon(a.kind)} size={12} />{a.kind}{a.active ? "" : " · resolved"}</span>
                <span className="time">{fmt(a.ts)}</span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
