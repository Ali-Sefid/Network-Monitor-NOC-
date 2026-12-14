export const THEMES = [
  { id: "corbel", label: "Corbel", description: "Light monochrome", swatches: ["#e7e7e3", "#fafaf8", "#151514"] },
  { id: "aurora", label: "Aurora", description: "Dark navy with cyan and violet", swatches: ["#04060f", "#22d3ee", "#a78bfa"] },
] as const;

export type Theme = typeof THEMES[number]["id"];
export const THEME_KEY = "aurora-noc-theme";
export const THEME_EVENT = "aurora-theme-change";

export function readTheme(): Theme {
  return document.documentElement.dataset.theme === "aurora" ? "aurora" : "corbel";
}

export function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme;
  window.dispatchEvent(new Event(THEME_EVENT));
}
