import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import Link from "next/link";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

const APP_NAME = process.env.NEXT_PUBLIC_APP_NAME ?? "KDI Crypto Lab";
const APP_COURSE =
  process.env.NEXT_PUBLIC_APP_COURSE ?? "Keamanan Data dan Informasi";
const APP_INST = process.env.NEXT_PUBLIC_APP_INSTITUTION ?? "UNESA 5 Magetan";

export const metadata: Metadata = {
  title: {
    default: `${APP_NAME} — ${APP_COURSE}`,
    template: `%s · ${APP_NAME}`,
  },
  description:
    "Platform pembelajaran interaktif untuk algoritma AES-128, AES-GCM, dan RSA-OAEP berbasis WebCrypto API.",
  applicationName: APP_NAME,
};

const NAV = [
  { href: "/", label: "Dashboard" },
  { href: "/aes", label: "AES-128 Visualizer" },
  { href: "/gcm", label: "AES-GCM" },
  { href: "/rsa", label: "RSA-OAEP" },
  { href: "/keys", label: "Key Manager" },
  { href: "/vault", label: "Secure Vault" },
] as const;

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html
      lang="id"
      className={`${geistSans.variable} ${geistMono.variable} antialiased`}
    >
      <body className="min-h-dvh flex flex-col">
        <header className="sticky top-0 z-40 border-b border-[var(--border)] bg-[color-mix(in_srgb,var(--background)_85%,transparent)] backdrop-blur">
          <div className="mx-auto max-w-6xl px-4 sm:px-6 py-3 flex items-center justify-between gap-4">
            <Link href="/" className="flex items-center gap-2 group">
              <span
                aria-hidden
                className="inline-block h-8 w-8 rounded-lg bg-gradient-to-br from-[var(--accent)] to-[var(--accent-2)] shadow-[0_0_24px_-4px_var(--accent)]"
              />
              <span className="flex flex-col leading-tight">
                <span className="text-sm font-semibold tracking-tight">
                  {APP_NAME}
                </span>
                <span className="text-[0.68rem] opacity-60">
                  {APP_COURSE} · {APP_INST}
                </span>
              </span>
            </Link>
            <nav className="hidden md:flex items-center gap-1 text-sm">
              {NAV.map((n) => (
                <Link key={n.href} href={n.href} className="btn-ghost">
                  {n.label}
                </Link>
              ))}
            </nav>
          </div>
          <nav
            aria-label="Mobile"
            className="md:hidden border-t border-[var(--border)] overflow-x-auto"
          >
            <ul className="flex gap-1 px-3 py-2 text-xs whitespace-nowrap">
              {NAV.map((n) => (
                <li key={n.href}>
                  <Link href={n.href} className="btn-ghost">
                    {n.label}
                  </Link>
                </li>
              ))}
            </ul>
          </nav>
        </header>

        <main className="flex-1 mx-auto max-w-6xl w-full px-4 sm:px-6 py-8">
          {children}
        </main>

        <footer className="border-t border-[var(--border)] py-6 text-xs opacity-60">
          <div className="mx-auto max-w-6xl px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-2">
            <span>
              © {new Date().getFullYear()} {APP_NAME} · {APP_INST}
            </span>
            <span className="font-mono">
              Zero-knowledge · WebCrypto API · Next.js 16
            </span>
          </div>
        </footer>
      </body>
    </html>
  );
}
