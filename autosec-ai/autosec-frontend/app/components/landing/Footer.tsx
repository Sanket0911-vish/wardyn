'use client';

import Link from "next/link";
import { ArrowRight } from "lucide-react";
import { WardynLogo } from "../brand/Logo";

const FOOTER_COLS = [
  {
    title: "Product",
    links: [
      { label: "Features", href: "#features" },
      { label: "Pricing", href: "#pricing" },
      { label: "Changelog", href: "#" },
      { label: "API Docs", href: "#" },
      { label: "Status", href: "#" },
    ],
  },
  {
    title: "Solutions",
    links: [
      { label: "For Startups", href: "#" },
      { label: "For Enterprise", href: "#" },
      { label: "For Agencies", href: "#" },
      { label: "CI/CD Integration", href: "#" },
      { label: "Compliance", href: "#" },
    ],
  },
  {
    title: "Resources",
    links: [
      { label: "Documentation", href: "#" },
      { label: "Blog", href: "#" },
      { label: "Security Guides", href: "#" },
      { label: "OWASP Cheat Sheet", href: "#" },
      { label: "Community", href: "#" },
    ],
  },
  {
    title: "Company",
    links: [
      { label: "About Us", href: "#" },
      { label: "Careers", href: "#" },
      { label: "Contact", href: "#" },
      { label: "Partners", href: "#" },
    ],
  },
  {
    title: "Legal",
    links: [
      { label: "Privacy Policy", href: "#" },
      { label: "Terms of Service", href: "#" },
      { label: "Security", href: "#" },
      { label: "Cookie Policy", href: "#" },
    ],
  },
];

const SOCIALS = [
  { label: "GitHub", path: "M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z" },
  { label: "Twitter", path: "M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z" },
  { label: "LinkedIn", path: "M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 01-2.063-2.065 2.064 2.064 0 112.063 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z" },
];

export function Footer() {
  return (
    <footer style={{ borderTop: "1px solid rgba(255,255,255,0.04)" }}>
      {/* Newsletter + Status */}
      <div className="py-16 md:py-20" style={{ background: "rgba(10,14,26,0.4)" }}>
        <div className="w-full max-w-[1440px] mx-auto px-6 lg:px-12 xl:px-16">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-12 items-center">
            <div>
              <h3 className="font-bold font-display text-[20px] mb-2" style={{ color: "#e2e8f0", letterSpacing: "-0.02em" }}>
                Stay ahead of vulnerabilities
              </h3>
              <p className="text-[14px] mb-6" style={{ color: "var(--text-secondary)" }}>
                Monthly security insights, OWASP updates, and product news. No spam.
              </p>
              <div className="flex gap-3 max-w-md">
                <input type="email" placeholder="you@company.com" className="input flex-1 text-[14px]" aria-label="Email address" />
                <button className="whitespace-nowrap text-[13px] font-semibold px-5 py-2.5 rounded-xl inline-flex items-center gap-2 transition-all duration-200"
                  style={{ background: "linear-gradient(135deg, #60a5fa, #3b82f6)", color: "#fff", boxShadow: "0 2px 16px rgba(96,165,250,0.25)" }}
                  onMouseEnter={e => { (e.currentTarget as HTMLButtonElement).style.boxShadow = "0 4px 24px rgba(96,165,250,0.35)"; (e.currentTarget as HTMLButtonElement).style.transform = "translateY(-1px)" }}
                  onMouseLeave={e => { (e.currentTarget as HTMLButtonElement).style.boxShadow = "0 2px 16px rgba(96,165,250,0.25)"; (e.currentTarget as HTMLButtonElement).style.transform = "translateY(0)" }}
                >
                  Subscribe
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>
            <div className="flex items-center gap-3 lg:justify-end">
              <div className="flex items-center gap-2 px-4 py-2.5 rounded-xl"
                style={{ background: "rgba(34,197,94,0.06)", border: "1px solid rgba(34,197,94,0.15)" }}
              >
                <span className="w-2 h-2 rounded-full animate-pulse" style={{ background: "#22c55e" }} />
                <span className="text-[12px] font-medium" style={{ color: "#22c55e", fontFamily: "var(--font-geist-mono), monospace" }}>
                  All systems operational
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Main Footer */}
      <div className="py-16 md:py-20">
        <div className="w-full max-w-[1440px] mx-auto px-6 lg:px-12 xl:px-16">
          {/* Brand + 5 equal link columns side by side on desktop */}
          <div className="lg:flex lg:gap-16 xl:gap-24 mb-14">
            {/* Brand column — auto width on desktop */}
            <div className="mb-10 lg:mb-0 lg:w-[280px] lg:shrink-0">
              <div className="mb-5">
                <WardynLogo variant="horizontal" size={44} showText={true} showTagline={false} theme="dark" />
              </div>
              <p className="text-[13px] leading-[1.7] mb-6" style={{ color: "var(--text-secondary)" }}>
                AI-powered DAST platform where every finding is high-confidence. Built for teams that ship secure software.
              </p>
              <div className="flex items-center gap-2">
                {SOCIALS.map(({ label, path }) => (
                  <a key={label} href="#" aria-label={label}
                    className="w-9 h-9 rounded-xl flex items-center justify-center transition-all duration-200"
                    style={{ background: "rgba(255,255,255,0.04)", border: "1px solid rgba(255,255,255,0.06)" }}
                    onMouseEnter={e => { (e.currentTarget as HTMLAnchorElement).style.background = "rgba(37,99,235,0.12)"; (e.currentTarget as HTMLAnchorElement).style.borderColor = "rgba(37,99,235,0.25)"; }}
                    onMouseLeave={e => { (e.currentTarget as HTMLAnchorElement).style.background = "rgba(255,255,255,0.04)"; (e.currentTarget as HTMLAnchorElement).style.borderColor = "rgba(255,255,255,0.06)"; }}
                  >
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" style={{ color: "var(--text-secondary)" }}>
                      <path d={path} />
                    </svg>
                  </a>
                ))}
              </div>
            </div>

            {/* 5 equal link columns — grid on mobile/tablet, flex row with equal widths on desktop */}
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:flex lg:flex-1 gap-x-8 xl:gap-x-12 gap-y-10">
              {FOOTER_COLS.map(col => (
                <div key={col.title} className="lg:flex-1">
                  <h4 className="text-[11px] font-bold uppercase tracking-wider mb-4" style={{ color: "var(--text-dim)" }}>{col.title}</h4>
                  <ul className="space-y-3">
                    {col.links.map(link => (
                      <li key={link.label}>
                        <a href={link.href}
                          className="text-[13px] transition-colors duration-200 inline-flex items-center gap-1"
                          style={{ color: "var(--text-secondary)", textDecoration: "none" }}
                          onMouseEnter={e => { (e.currentTarget as HTMLAnchorElement).style.color = "#60a5fa"; }}
                          onMouseLeave={e => { (e.currentTarget as HTMLAnchorElement).style.color = "var(--text-secondary)"; }}
                        >
                          {link.label}
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          </div>

          {/* Bottom */}
          <div className="pt-8 flex flex-col sm:flex-row items-center justify-between gap-4"
            style={{ borderTop: "1px solid rgba(255,255,255,0.05)" }}
          >
            <p className="text-[12px]" style={{ color: "var(--text-dim)" }}>
              &copy; {new Date().getFullYear()} Wardyn Security, Inc. All rights reserved.
            </p>
            <div className="flex items-center gap-4 flex-wrap justify-center">
              {["SOC 2", "GDPR", "ISO 27001", "NIST", "OWASP"].map(b => (
                <span key={b} className="text-[10px] font-bold px-2.5 py-1 rounded-md"
                  style={{ background: "rgba(255,255,255,0.03)", border: "1px solid rgba(255,255,255,0.06)", color: "var(--text-dim)" }}
                >
                  {b}
                </span>
              ))}
            </div>
          </div>
        </div>
      </div>
    </footer>
  );
}
