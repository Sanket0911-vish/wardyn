"use client";

import { useRef } from "react";
import { Shield, Brain, Zap, Lock, Eye, Globe } from "lucide-react";
import { LandingSection, SectionHeader, Reveal } from "./Primitives";

const REASONS = [
  {
    icon: Brain,
    title: "AI-First Architecture",
    desc: "Not bolt-on AI — built from the ground up with AI analyzing every finding for exploitability and attack chain mapping.",
    color: "#8b5cf6",
    stat: "94%",
    statLabel: "AI confidence rate",
  },
  {
    icon: Shield,
    title: "Zero False Positives",
    desc: "Multi-layer verification: secondary probes, response pattern analysis, behavioral comparison. Every finding is high-confidence.",
    color: "#22c55e",
    stat: "<1%",
    statLabel: "False positive rate",
  },
  {
    icon: Zap,
    title: "30+ Parallel Scanners",
    desc: "XSS, SQLi, CSRF, IDOR, SSRF, SSTI, XXE — running concurrently with intelligent crawl and WAF detection.",
    color: "#f59e0b",
    stat: "30+",
    statLabel: "Vulnerability scanners",
  },
  {
    icon: Lock,
    title: "Enterprise Data Safety",
    desc: "AES-256 encryption, auto-delete after scan, credential redaction before AI. Your data stays yours.",
    color: "#3b82f6",
    stat: "256-bit",
    statLabel: "AES encryption",
  },
  {
    icon: Eye,
    title: "Evidence-Based Reports",
    desc: "CVSS 3.1 scores, OWASP mapping, CWE references, request/response evidence, and remediation steps.",
    color: "#06b6d4",
    stat: "CVSS",
    statLabel: "3.1 scoring",
  },
  {
    icon: Globe,
    title: "Works Everywhere",
    desc: "REST API integrates with any CI/CD pipeline. GitHub Actions, GitLab CI, Jenkins — trigger scans anywhere.",
    color: "#ec4899",
    stat: "REST",
    statLabel: "API integration",
  },
];

export function WhyWardyn() {
  const ref = useRef(null);

  return (
    <LandingSection id="why-wardyn">
      <SectionHeader
        label="Why Wardyn"
        title="The AI security platform teams actually trust"
        description="Purpose-built for the age of AI. Every layer designed for accuracy, speed, and data safety."
      />

      <div ref={ref} className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5 md:gap-6">
        {REASONS.map((reason, i) => {
          const Icon = reason.icon;
          return (
            <Reveal key={i} delay={i * 0.08}>
              <div
                className="group relative rounded-2xl p-7 h-full overflow-hidden"
                style={{
                  background: "rgba(255,255,255,0.02)",
                  border: "1px solid rgba(255,255,255,0.06)",
                  transition: "all 0.4s cubic-bezier(0.22,1,0.36,1)",
                }}
                onMouseEnter={(e) => {
                  const el = e.currentTarget;
                  el.style.borderColor = `${reason.color}30`;
                  el.style.boxShadow = `0 16px 48px rgba(0,0,0,0.3), 0 0 40px ${reason.color}08`;
                  el.style.transform = "translateY(-3px)";
                  el.style.background = `linear-gradient(135deg, ${reason.color}08 0%, rgba(255,255,255,0.02) 100%)`;
                }}
                onMouseLeave={(e) => {
                  const el = e.currentTarget;
                  el.style.borderColor = "rgba(255,255,255,0.06)";
                  el.style.boxShadow = "none";
                  el.style.transform = "translateY(0)";
                  el.style.background = "rgba(255,255,255,0.02)";
                }}
              >
                {/* Gradient line on hover */}
                <div
                  className="absolute top-0 left-0 right-0 h-[2px] opacity-0 group-hover:opacity-100 transition-opacity duration-500"
                  style={{
                    background: `linear-gradient(90deg, transparent, ${reason.color}, transparent)`,
                  }}
                />

                <div className="flex items-start justify-between mb-5">
                  <div
                    className="w-12 h-12 rounded-xl flex items-center justify-center"
                    style={{
                      background: `${reason.color}12`,
                      border: `1px solid ${reason.color}20`,
                    }}
                  >
                    <Icon className="w-5 h-5" style={{ color: reason.color }} />
                  </div>
                  <div className="text-right">
                    <div
                      className="text-2xl font-bold font-display"
                      style={{ color: reason.color, letterSpacing: "-0.03em" }}
                    >
                      {reason.stat}
                    </div>
                    <div className="text-[10px] font-medium" style={{ color: "var(--text-dim)" }}>
                      {reason.statLabel}
                    </div>
                  </div>
                </div>

                <h3
                  className="font-semibold text-[17px] mb-2.5 font-display"
                  style={{ color: "#e2e8f0", letterSpacing: "-0.015em" }}
                >
                  {reason.title}
                </h3>
                <p className="text-[14px] leading-[1.7]" style={{ color: "var(--text-secondary)" }}>
                  {reason.desc}
                </p>
              </div>
            </Reveal>
          );
        })}
      </div>
    </LandingSection>
  );
}
