import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "Preflight — AI Software Trust Platform",
  description:
    "The pre-deployment trust layer for AI-built software. Scan your repo, get a Trust Score, and know if you're cleared for launch.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <nav className="nav">
          <div className="container nav-inner">
            <Link href="/" className="brand">
              <span className="brand-glyph">▲</span>
              PRE<em>FLIGHT</em>
            </Link>
            <div className="nav-links">
              <Link href="/scan">New scan</Link>
              <Link href="/reports">Reports</Link>
            </div>
          </div>
        </nav>
        {children}
        <footer className="container footer">
          <span>PREFLIGHT · AI Software Trust Platform</span>
          <span>Static analysis + supply-chain intel · No code leaves your server</span>
        </footer>
      </body>
    </html>
  );
}
