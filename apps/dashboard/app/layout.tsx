import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

// Always rendered per request: data is live and each response has its own script nonce.
export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Saber dashboard" };

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header>
          <a href="/">Saber</a>
          <span className="muted">read-only dashboard</span>
        </header>
        <main>{children}</main>
      </body>
    </html>
  );
}
