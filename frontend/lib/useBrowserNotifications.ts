"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { Alert } from "@/lib/api";

const KEY = "aurora-noc-browser-notif";
export type NotifPermission = NotificationPermission | "unsupported";

/** Fires a desktop notification for each newly-active alert while enabled.
 *  The first snapshot is primed silently so enabling never floods old alerts. */
export function useBrowserNotifications(active: Alert[]) {
  const [enabled, setEnabledState] = useState(false);
  const [permission, setPermission] = useState<NotifPermission>("unsupported");
  const seen = useRef<Set<number>>(new Set());
  const primed = useRef(false);

  useEffect(() => {
    if (typeof window === "undefined" || !("Notification" in window)) {
      setPermission("unsupported");
      return;
    }
    setPermission(Notification.permission);
    try { setEnabledState(localStorage.getItem(KEY) === "1"); } catch { /* private mode */ }
  }, []);

  const setEnabled = useCallback((v: boolean) => {
    setEnabledState(v);
    try { localStorage.setItem(KEY, v ? "1" : "0"); } catch { /* private mode */ }
  }, []);

  const requestPermission = useCallback(async (): Promise<NotifPermission> => {
    if (typeof window === "undefined" || !("Notification" in window)) return "unsupported";
    const p = await Notification.requestPermission();
    setPermission(p);
    return p;
  }, []);

  useEffect(() => {
    if (!enabled || permission !== "granted") {
      active.forEach((a) => seen.current.add(a.id));
      return;
    }
    if (!primed.current) {
      active.forEach((a) => seen.current.add(a.id));
      primed.current = true;
      return;
    }
    active.forEach((a) => {
      if (seen.current.has(a.id)) return;
      seen.current.add(a.id);
      if (a.notification_muted || a.acknowledged_at) return;
      try {
        new Notification(`Aurora NOC · ${a.kind}`, { body: a.message, tag: `alert-${a.id}` });
      } catch { /* some browsers require a service worker; ignore */ }
    });
  }, [active, enabled, permission]);

  return { enabled, setEnabled, permission, requestPermission };
}
