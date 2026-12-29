import Link from "next/link";
import Icon from "@/components/Icon";
import { administratorPages, toolPages, type ToolPage } from "@/lib/tool-pages";

const tools = ["discover", "topology", "reports", "network-tools", "manage", "settings", "calendar", "notifications", "war-room", "profile", "users"] as const satisfies readonly ToolPage[];

export default function WorkspaceDock({ tool, onDashboardClick, administrator }: {
  tool?: ToolPage; onDashboardClick?: () => void; administrator: boolean;
}) {
  const destinations = [
    { href: "/", label: "Dashboard", icon: "home" as const, current: !tool },
    ...tools.filter(key => administrator || !administratorPages.has(key))
      .map(key => ({ href: `/tools/${key}`, ...toolPages[key], current: tool === key })),
  ];

  return <nav className="workspace-dock" aria-label="Workspace navigation">
    {destinations.map(({ href, label, icon, current }) =>
      <Link key={href} href={href} aria-label={label} aria-current={current ? "page" : undefined}
        onClick={href === "/" && onDashboardClick ? (event) => {
          if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
          event.preventDefault();
          onDashboardClick();
        } : undefined}>
        <span className="workspace-dock-icon"><Icon name={icon} size={22} /></span>
        <span className="workspace-dock-label" aria-hidden="true">{label}</span>
      </Link>
    )}
  </nav>;
}
