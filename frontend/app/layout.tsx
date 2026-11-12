import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Network Monitor — Aurora NOC",
  description: "Live network & host monitoring dashboard with a glassmorphic NOC interface.",
};

export const viewport: Viewport = {
  themeColor: "#04060f",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="aurora" aria-hidden="true">
          <div className="blob b1" />
          <div className="blob b2" />
          <div className="blob b3" />
          <div className="blob b4" />
          <div className="grid" />
          <div className="grain" />
          <div className="vignette" />
        </div>
        {children}
      </body>
    </html>
  );
}