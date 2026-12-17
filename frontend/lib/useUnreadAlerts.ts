"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { Alert } from "@/lib/api";

const STORAGE_KEY = "aurora-noc-read-alerts";

function alertKey(alert: Alert) {
  // The timestamp distinguishes IDs reused after a database restore or reset.
  return `${alert.id}:${alert.ts}`;
}

function readStoredKeys(): string[] {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    return Array.isArray(stored) ? stored.filter((key): key is string => typeof key === "string") : [];
  } catch {
    return [];
  }
}

export function useUnreadAlerts(active: Alert[]) {
  const [readKeys, setReadKeys] = useState<Set<string>>(new Set());
  const currentKeys = useRef(readKeys);

  useEffect(() => {
    const sync = () => {
      const current = currentKeys.current;
      const next = new Set([...current, ...readStoredKeys()]);
      if (next.size === current.size) return;
      currentKeys.current = next;
      setReadKeys(next);
    };
    const onStorage = (event: StorageEvent) => { if (event.key === STORAGE_KEY) sync(); };
    sync();
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const markRead = useCallback((alerts: Alert[]) => {
    const seen = alerts.filter(alert => alert.active).map(alertKey);
    const current = currentKeys.current;
    if (seen.every(key => current.has(key))) return;
    const next = new Set([...current, ...readStoredKeys(), ...seen]);
    currentKeys.current = next;
    setReadKeys(next);
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify([...next])); } catch { /* Keep read state in memory. */ }
  }, []);

  const unreadCount = active.reduce((count, alert) => count + Number(!readKeys.has(alertKey(alert))), 0);
  return { unreadCount, markRead };
}
