import type { IconName } from "@/components/Icon";

export const toolPages = {
  notifications: { label: "Notifications", icon: "bell-ring" },
  discover: { label: "Discover", icon: "radar" },
  topology: { label: "Topology", icon: "share-2" },
  reports: { label: "Reports", icon: "report" },
  "network-tools": { label: "Tools", icon: "calculator" },
  calendar: { label: "Calendar", icon: "clock" },
  "war-room": { label: "War Room", icon: "maximize" },
  manage: { label: "Manage targets", icon: "grid" },
  settings: { label: "Settings", icon: "sliders" },
  profile: { label: "Profile", icon: "user" },
  users: { label: "Users", icon: "shield" },
} satisfies Record<string, { label: string; icon: IconName }>;

export type ToolPage = keyof typeof toolPages;
export const administratorPages: ReadonlySet<ToolPage> = new Set(["users", "manage", "settings", "notifications"]);
