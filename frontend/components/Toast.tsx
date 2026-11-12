"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Icon from "@/components/Icon";

export type ToastKind = "success" | "error" | "info";
export interface ToastAction { label: string; onClick: () => void }
export interface ToastItem { id: number; message: string; kind: ToastKind; action?: ToastAction }
export type Notify = (message: string, kind?: ToastKind, action?: ToastAction) => void;

export function useToasts() {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const idRef = useRef(0);
  const timers = useRef(new Map<number, ReturnType<typeof setTimeout>>());

  const dismiss = useCallback((id: number) => {
    setToasts((t) => t.filter((x) => x.id !== id));
    const tm = timers.current.get(id);
    if (tm) clearTimeout(tm);
    timers.current.delete(id);
  }, []);

  const notify = useCallback<Notify>((message, kind = "success", action) => {
    const id = ++idRef.current;
    setToasts((t) => [...t.slice(-3), { id, message, kind, action }]);
    timers.current.set(id, setTimeout(() => dismiss(id), action ? 7000 : 4200));
  }, [dismiss]);

  useEffect(() => {
    const map = timers.current;
    return () => map.forEach((tm) => clearTimeout(tm));
  }, []);

  return { toasts, notify, dismiss };
}

export function Toasts({ toasts, onDismiss }: { toasts: ToastItem[]; onDismiss: (id: number) => void }) {
  return (
    <div className="toasts" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast ${t.kind}`}>
          <span className="t-ico">
            <Icon name={t.kind === "success" ? "check-circle" : t.kind === "error" ? "alert-triangle" : "info"} size={17} />
          </span>
          <span className="t-msg">{t.message}</span>
          {t.action && (
            <button className="t-action" onClick={() => { t.action?.onClick(); onDismiss(t.id); }}>
              {t.action.label}
            </button>
          )}
          <button className="t-close" onClick={() => onDismiss(t.id)} aria-label="Dismiss notification">
            <Icon name="x" size={15} />
          </button>
        </div>
      ))}
    </div>
  );
}