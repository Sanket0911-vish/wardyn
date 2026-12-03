"use client";

import { Globe, Brain, FileText, Users, Zap, Lock } from "lucide-react";
import { LandingSection, SectionHeader, Reveal, TiltCard } from "./Primitives";

const FEATURES = [
  {
    icon: Globe,
    title: "Comprehensive DAST Scanning",
    desc: "30+ vulnerability scanners running in parallel — XSS, SQLi, CSRF, IDOR, SSRF, SSTI, XXE, and more.",
    color: "#2563eb",
    tags: ["SQLi", "XSS", "CSRF", "IDOR", "SSRF", "SSTI"],
  },
  {
    icon: Brain,
    title: "AI-Powered Analysis",
    desc: "AI verifies every finding for exploitability, maps attack chains, and ensures high-confidence results.",
    color: "#8b5cf6",
    highlight: true,
  },
  {
    icon: FileText,
    title: "Evidence-Based Reports",
    desc: "CVSS 3.1 scores, OWASP mapping, CWE references, request/response evidence, and remediation steps.",
    color: "#22c55e",
  },
  {
    icon: Users,
    title: "Built for Teams",
    desc: "No security expertise required. Clear severity ratings, business context, and actionable fixes.",
    color: "#f59e0b",
  },
  {
    icon: Lock,
    title: "Data Safety First",
    desc: "AES-256 encryption, auto-delete after scan, credential redaction — enterprise-grade protection.",
    color: "#06b6d4",
  },
  {
    icon: Zap,
    title: "CI/CD Integration",
    desc: "REST API works with GitHub Actions, GitLab CI, Jenkins — trigger scans from anywhere.",
    color: "#ec4899",
  },
];

export function Features() {
  return (
    <LandingSection id="features">
      <SectionHeader
        label="Capabilities"
        title="Everything you need to ship secure software"
        description="Automated depth of a security team. Simplicity of a developer tool. Zero noise."
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5 md:gap-6">
        {FEATURES.map((f, i) => {
          const Icon = f.icon;
          return (
            <Reveal key={i} delay={i * 0.07}>
              <TiltCard className="h-full">
                <div
                  className="rounded-2xl p-7 relative overflow-hidden group h-full flex flex-col"
                  style={{
                    background: "rgba(255,255,255,0.02)",
                    border: "1px solid rgba(255,255,255,0.06)",
                    transition: "all 0.4s cubic-bezier(0.22,1,0.36,1)",
                  }}
                  onMouseEnter={(e) => {
                    const el = e.currentTarget;
                    el.style.borderColor = `${f.color}30`;
                    el.style.boxShadow = `0 16px 48px rgba(0,0,0,0.3), 0 0 40px ${f.color}08`;
                    el.style.background = `linear-gradient(135deg, ${f.color}06 0%, rgba(255,255,255,0.02) 100%)`;
                  }}
                  onMouseLeave={(e) => {
                    const el = e.currentTarget;
                    el.style.borderColor = "rgba(255,255,255,0.06)";
                    el.style.boxShadow = "none";
                    el.style.background = "rgba(255,255,255,0.02)";
                  }}
                >
                  <div
                    className="absolute top-0 left-0 right-0 h-[2px] opacity-0 group-hover:opacity-100 transition-opacity duration-500"
                    style={{
                      background: `linear-gradient(90deg, transparent, ${f.color}, transparent)`,
                    }}
                  />

                  <div
                    className="w-12 h-12 rounded-xl flex items-center justify-center mb-5"
                    style={{ background: `${f.color}12`, border: `1px solid ${f.color}20` }}
                  >
                    <Icon className="w-5 h-5" style={{ color: f.color }} />
                  </div>

                  <h3
                    className="font-semibold text-[17px] mb-2.5 font-display"
                    style={{ color: "#e2e8f0", letterSpacing: "-0.015em" }}
                  >
                    {f.title}
                  </h3>
                  <p
                    className="text-[14px] leading-[1.7] flex-1"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {f.desc}
                  </p>

                  {f.tags && (
                    <div className="flex flex-wrap gap-2 mt-5">
                      {f.tags.map((tag) => (
                        <span
                          key={tag}
                          className="text-[10px] font-bold font-mono px-2 py-1 rounded-lg"
                          style={{
                            background: `${f.color}10`,
                            border: `1px solid ${f.color}18`,
                            color: f.color,
                          }}
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  )}

                  {f.highlight && (
                    <div
                      className="mt-5 rounded-xl p-3"
                      style={{
                        background: "rgba(139,92,246,0.06)",
                        border: "1px solid rgba(139,92,246,0.12)",
                      }}
                    >
                      <div className="flex items-center gap-2 mb-1">
                        <span className="pulse-dot pulse-dot-success !w-[6px] !h-[6px]" />
                        <span className="text-[11px] font-semibold" style={{ color: "#c4b5fd" }}>
                          AI Analysis Active
                        </span>
                      </div>
                      <p
                        className="text-[11px] leading-relaxed"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        Mapping attack chains across all findings with 94% confidence
                      </p>
                    </div>
                  )}
                </div>
              </TiltCard>
            </Reveal>
          );
        })}
      </div>
    </LandingSection>
  );
}
