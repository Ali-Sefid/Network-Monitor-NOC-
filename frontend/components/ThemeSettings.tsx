"use client";

import { useEffect, useSyncExternalStore } from "react";
import { applyTheme, readTheme, THEMES, THEME_EVENT, THEME_KEY } from "@/lib/theme";

function subscribe(onChange: () => void) {
  window.addEventListener(THEME_EVENT, onChange);
  return () => window.removeEventListener(THEME_EVENT, onChange);
}

export default function ThemeSettings() {
  const theme = useSyncExternalStore(subscribe, readTheme, () => "corbel");

  return <section className="panel theme-settings" aria-labelledby="theme-heading">
    <h2 id="theme-heading">Theme</h2>
    <p>Choose the appearance for this browser.</p>
    <div className="theme-choices" role="group" aria-labelledby="theme-heading">
      {THEMES.map(({id, label, description, swatches}) => (
        <label className="theme-choice" key={id}>
          <input type="radio" name="theme" value={id} checked={theme === id}
            onChange={() => {
              try { localStorage.setItem(THEME_KEY, id); } catch { /* Still apply for the current page. */ }
              applyTheme(id);
            }} />
          <span>
            <strong>{label}</strong>
            <small>{description}</small>
          </span>
          <span className="theme-swatches" aria-hidden="true">
            {swatches.map(color => <i key={color} style={{ backgroundColor: color }} />)}
          </span>
        </label>
      ))}
    </div>
  </section>;
}

export function SyncTheme() {
  useEffect(() => {
    function sync(event: StorageEvent) {
      if (event.key === THEME_KEY || event.key === null) {
        applyTheme(event.newValue === "aurora" ? "aurora" : "corbel");
      }
    }
    window.addEventListener("storage", sync);
    return () => window.removeEventListener("storage", sync);
  }, []);
  return null;
}
