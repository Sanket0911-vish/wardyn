"use client";

import { Star } from "lucide-react";
import { LandingSection, SectionHeader, Reveal } from "./Primitives";

const TESTIMONIALS = [
  {
    quote:
      "Wardyn caught a critical SQL injection our manual review missed. Every finding came with proof — secondary verification, evidence analysis, and clear remediation. Game changer.",
    name: "Alex Chen",
    role: "Lead QA Engineer",
    company: "FinTech SaaS · Series B",
    initial: "AC",
    rating: 5,
  },
  {
    quote:
      "We replaced 3 separate security tools with Wardyn. Scan time dropped from 45 minutes to 4, and we can finally ship with confidence. The attack chain mapping is unmatched.",
    name: "Sarah Mitchell",
    role: "VP of Engineering",
    company: "HealthTech · Series A",
    initial: "SM",
    rating: 5,
  },
  {
    quote:
      "Instead of 50 isolated findings, we got 3 clear exploit paths with remediation steps. Our SOC 2 audit passed on the first try. This is what security testing should feel like.",
    name: "Marcus Johnson",
    role: "CISO",
    company: "E-Commerce · 200+ employees",
    initial: "MJ",
    rating: 5,
  },
];

export function Testimonials() {
  return (
    <LandingSection>
      <SectionHeader
        label="Testimonials"
        title="Trusted by teams that ship secure software"
        description="Real results from engineering teams who chose Wardyn over traditional security tools."
      />

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {TESTIMONIALS.map((t, i) => (
          <Reveal key={i} delay={i * 0.1}>
            <div
              className="p-8 rounded-2xl h-full flex flex-col relative group"
              style={{
                background: "rgba(255,255,255,0.02)",
                border: "1px solid rgba(255,255,255,0.06)",
                transition: "all 0.4s cubic-bezier(0.22,1,0.36,1)",
              }}
              onMouseEnter={(e) => {
                (e.currentTarget as HTMLDivElement).style.borderColor = "rgba(37,99,235,0.2)";
                (e.currentTarget as HTMLDivElement).style.boxShadow =
                  "0 16px 48px rgba(0,0,0,0.3), 0 0 40px rgba(37,99,235,0.06)";
                (e.currentTarget as HTMLDivElement).style.transform = "translateY(-3px)";
              }}
              onMouseLeave={(e) => {
                (e.currentTarget as HTMLDivElement).style.borderColor = "rgba(255,255,255,0.06)";
                (e.currentTarget as HTMLDivElement).style.boxShadow = "none";
                (e.currentTarget as HTMLDivElement).style.transform = "translateY(0)";
              }}
            >
              {/* Quote mark */}
              <div
                className="absolute top-5 right-7 text-[4rem] leading-none font-display select-none pointer-events-none"
                style={{ color: "rgba(37,99,235,0.06)" }}
              >
                &ldquo;
              </div>

              {/* Stars */}
              <div className="flex gap-1 mb-5">
                {[...Array(t.rating)].map((_, j) => (
                  <Star key={j} className="w-4 h-4" style={{ color: "#f59e0b", fill: "#f59e0b" }} />
                ))}
              </div>

              {/* Quote */}
              <blockquote
                className="text-[14.5px] leading-[1.75] flex-1 mb-6"
                style={{ color: "var(--text-secondary)" }}
              >
                &ldquo;{t.quote}&rdquo;
              </blockquote>

              {/* Author */}
              <div
                className="flex items-center gap-3 pt-5"
                style={{ borderTop: "1px solid rgba(255,255,255,0.06)" }}
              >
                <div
                  className="w-10 h-10 rounded-full flex items-center justify-center text-[12px] font-bold shrink-0"
                  style={{
                    background: "linear-gradient(135deg,rgba(37,99,235,0.2),rgba(124,58,237,0.2))",
                    color: "#93c5fd",
                  }}
                >
                  {t.initial}
                </div>
                <div>
                  <p className="text-[13px] font-semibold" style={{ color: "#e2e8f0" }}>
                    {t.name}
                  </p>
                  <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>
                    {t.role} · {t.company}
                  </p>
                </div>
              </div>
            </div>
          </Reveal>
        ))}
      </div>
    </LandingSection>
  );
}
