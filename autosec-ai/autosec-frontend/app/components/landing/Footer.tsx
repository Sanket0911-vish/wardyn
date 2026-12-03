"use client";

import { WardynLogo } from "../brand/Logo";

const FOOTER_COLS = [
  {
    title: "Product",
    links: [
      { label: "Features", href: "#features" },
      { label: "How it works", href: "#how-it-works" },
      { label: "Pricing", href: "#pricing" },
    ],
  },
  {
    title: "Resources",
    links: [
      { label: "Security", href: "#security" },
      { label: "FAQ", href: "#faq" },
    ],
  },
];

export function Footer() {
  return (
    <footer style={{ borderTop: "1px solid rgba(255,255,255,0.04)" }}>
      <div className="py-16 md:py-20">
        <div className="w-full max-w-[1440px] mx-auto px-6 lg:px-12 xl:px-16">
          <div className="lg:flex lg:gap-16 xl:gap-24 mb-14">
            <div className="mb-10 lg:mb-0 lg:w-[280px] lg:shrink-0">
              <div className="mb-5">
                <WardynLogo
                  variant="horizontal"
                  size={44}
                  showText={true}
                  showTagline={false}
                  theme="dark"
                />
              </div>
              <p className="text-[13px] leading-[1.7]" style={{ color: "var(--text-secondary)" }}>
                AI-powered DAST platform where every finding is high-confidence. Built for teams
                that ship secure software.
              </p>
            </div>

            <div className="grid grid-cols-2 lg:flex lg:flex-1 gap-x-8 xl:gap-x-12 gap-y-10">
              {FOOTER_COLS.map((col) => (
                <div key={col.title} className="lg:flex-1">
                  <h4
                    className="text-[11px] font-bold uppercase tracking-wider mb-4"
                    style={{ color: "var(--text-dim)" }}
                  >
                    {col.title}
                  </h4>
                  <ul className="space-y-3">
                    {col.links.map((link) => (
                      <li key={link.label}>
                        <a
                          href={link.href}
                          className="text-[13px] transition-colors duration-200 inline-flex items-center gap-1"
                          style={{ color: "var(--text-secondary)", textDecoration: "none" }}
                          onMouseEnter={(e) => {
                            (e.currentTarget as HTMLAnchorElement).style.color = "#60a5fa";
                          }}
                          onMouseLeave={(e) => {
                            (e.currentTarget as HTMLAnchorElement).style.color =
                              "var(--text-secondary)";
                          }}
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
          <div
            className="pt-8 flex flex-col sm:flex-row items-center justify-between gap-4"
            style={{ borderTop: "1px solid rgba(255,255,255,0.05)" }}
          >
            <p className="text-[12px]" style={{ color: "var(--text-dim)" }}>
              &copy; {new Date().getFullYear()} Wardyn Security, Inc. All rights reserved.
            </p>
            <div className="flex items-center gap-4 flex-wrap justify-center">
              {["SOC 2", "GDPR", "ISO 27001", "NIST", "OWASP"].map((b) => (
                <span
                  key={b}
                  className="text-[10px] font-bold px-2.5 py-1 rounded-md"
                  style={{
                    background: "rgba(255,255,255,0.03)",
                    border: "1px solid rgba(255,255,255,0.06)",
                    color: "var(--text-dim)",
                  }}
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
