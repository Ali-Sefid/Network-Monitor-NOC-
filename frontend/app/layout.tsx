import type { Metadata, Viewport } from "next";
import { SyncTheme } from "@/components/ThemeSettings";
import AuthGate from "@/components/AuthGate";
import { THEME_KEY } from "@/lib/theme";
import "./globals.css";
import "./corbel.css";

export const metadata: Metadata = {
  title: "Network Monitor — Aurora NOC",
  description: "Live network monitoring, device inventory, and incident tracking in Aurora NOC.",
  other: { "page-type": "software", "site-kind": "software" },
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" data-type="software" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: `try { if (localStorage.getItem(${JSON.stringify(THEME_KEY)}) === "aurora") document.documentElement.dataset.theme = "aurora"; } catch {}` }} />
      </head>
      <body>
        <SyncTheme />
        <AuthGate>{children}</AuthGate>
      </body>
    </html>
  );
}
