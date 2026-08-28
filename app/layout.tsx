import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AttackLens — Private Security Lab",
  description: "A private, production-safe security scanner for websites you own.",
  other: { "codex-preview": "development" },
  icons: { icon: "/favicon.svg", shortcut: "/favicon.svg" },
};
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en" className="dark"><body className="antialiased">{children}</body></html>;
}
