import { notFound } from "next/navigation";
import MonitoringWorkspace from "@/components/MonitoringWorkspace";
import { toolPages, type ToolPage } from "@/lib/tool-pages";

export function generateStaticParams() {
  return Object.keys(toolPages).map(tool => ({ tool }));
}

export default async function ToolRoute({ params }: { params: Promise<{ tool: string }> }) {
  const { tool } = await params;
  if (!Object.hasOwn(toolPages, tool)) notFound();
  return <MonitoringWorkspace tool={tool as ToolPage} />;
}
