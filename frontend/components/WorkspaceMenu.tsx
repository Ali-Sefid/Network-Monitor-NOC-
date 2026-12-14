"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import Icon from "@/components/Icon";
import { toolPages, type ToolPage } from "@/lib/tool-pages";

export default function WorkspaceMenu({ tool }: { tool?: ToolPage }) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const dismiss = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", dismiss);
    return () => document.removeEventListener("pointerdown", dismiss);
  }, [open]);

  return <div ref={root} className="workspace-menu" onKeyDown={event => {
    if (event.key === "Escape" && open) {
      event.stopPropagation();
      setOpen(false);
      trigger.current?.focus();
    }
  }}>
    <button ref={trigger} type="button" className="btn ghost workspace-menu-toggle"
      aria-expanded={open} aria-controls="workspace-navigation" onClick={() => setOpen(value => !value)}>
      <Icon name={open ? "x" : "menu"} size={20} /> Menu
    </button>
    <nav id="workspace-navigation" aria-label="Workspace navigation" hidden={!open}
      onBlur={event => { if (!root.current?.contains(event.relatedTarget)) setOpen(false); }}>
      <Link href="/" aria-current={!tool ? "page" : undefined} onClick={() => setOpen(false)}>
        <Icon name="activity" size={17} />Dashboard
      </Link>
      {Object.entries(toolPages).map(([key, page]) =>
        <Link key={key} href={`/tools/${key}`} aria-current={tool === key ? "page" : undefined}
          onClick={() => setOpen(false)}><Icon name={page.icon} size={17} />{page.label}</Link>
      )}
    </nav>
  </div>;
}
