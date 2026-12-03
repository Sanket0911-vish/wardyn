import type { Metadata } from "next";
import { Geist, DM_Sans, Geist_Mono, Space_Grotesk } from "next/font/google";
import "./globals.css";
import { Providers } from "./providers";

const geist = Geist({
  variable: "--font-geist",
  subsets: ["latin"],
  weight: ["500", "600", "700", "800"],
  display: "swap",
});

const dmSans = DM_Sans({
  variable: "--font-dm-sans",
  subsets: ["latin"],
  weight: ["400", "500", "600", "700", "800"],
  display: "swap",
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
  weight: ["500", "600"],
  display: "swap",
});

const spaceGrotesk = Space_Grotesk({
  variable: "--font-space-grotesk",
  subsets: ["latin"],
  weight: ["500", "700"],
  display: "swap",
});

export const metadata: Metadata = {
  title: "Wardyn — Intelligence Behind Every Decision",
  description:
    "AI-powered security testing platform with 30+ scanners, secondary verification, and zero false-positive guarantee. Built for teams that ship secure software.",
  keywords: [
    "security testing",
    "DAST",
    "vulnerability scanning",
    "AI security",
    "OWASP",
    "penetration testing",
  ],
  icons: {
    icon: "/favicon.svg",
    apple: "/favicon.svg",
    shortcut: "/favicon.svg",
  },
  openGraph: {
    title: "Wardyn — AI-Powered Security Testing",
    description:
      "Find real vulnerabilities before attackers do. 30+ scanners, AI validation, zero false positives.",
    type: "website",
    siteName: "Wardyn",
  },
  twitter: {
    card: "summary_large_image",
    title: "Wardyn — AI-Powered Security Testing",
    description: "Find real vulnerabilities before attackers do.",
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`${geist.variable} ${dmSans.variable} ${geistMono.variable} ${spaceGrotesk.variable} h-full`}
    >
      <body className="min-h-full flex flex-col antialiased">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
