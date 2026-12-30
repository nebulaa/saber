import type { Metadata } from "next";
import type { ReactNode } from "react";
import logo from "../../../assets/logo.svg";
import "./globals.css";

// Always rendered per request: data is live and each response has its own script nonce.
export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Saber dashboard", icons: { icon: logo.src } };

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header>
          <a className="brand" href="/"><img src={logo.src} alt="" width={26} height={26} />Saber</a>
          <a className="quiet" href="/runs">All targets</a>
        </header>
        <main>{children}</main>
      </body>
    </html>
  );
}
