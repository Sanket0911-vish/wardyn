"use client";

import { Shield, Lock, Eye, Trash2, Server, Key } from "lucide-react";
import { LandingSection, SectionHeader, Reveal } from "./Primitives";

const BENEFITS = [
  {
    icon: Key,
    title: "Encryption at Rest",
    desc: "AES-256-GCM encryption with envelope encryption and AWS KMS integration.",
    color: "#06b6d4",
  },
  {
    icon: Server,
    title: "Data Isolation",
    desc: "Per-tenant sandbox execution with network-locked isolation. Zero cross-tenant access.",
    color: "#22c55e",
  },
  {
    icon: Eye,
    title: "AI Privacy",
    desc: "URLs hashed, credentials redacted, PII stripped before any data reaches AI models.",
    color: "#8b5cf6",
  },
  {
    icon: Trash2,
    title: "Auto-Delete",
    desc: "Credentials auto-expire after scan. GDPR Article 17 supported. One-click deletion.",
    color: "#f59e0b",
  },
  {
    icon: Shield,
    title: "Audit Logging",
    desc: "Tamper-proof access logs with real-time monitoring and compliance report export.",
    color: "#ef4444",
  },
  {
    icon: Lock,
    title: "Zero Trust",
    desc: "JWT verification, session management, role-based access. Every request verified.",
    color: "#3b82f6",
  },
];

export function EnterpriseBenefits() {
  return (
    <LandingSection id="enterprise" dark>
      <SectionHeader
        label="Enterprise Security"
        title="Built with security-first architecture"
        description="Every layer designed to protect your data. Enterprise-grade from day one."
      />

      {/* Data Flow */}
      <Reveal className="mb-16">
        <div
          className="rounded-2xl p-8 md:p-10"
          style={{
            background: "rgba(255,255,255,0.02)",
            border: "1px solid rgba(255,255,255,0.06)",
          }}
        >
          <h3
            className="text-center text-[16px] font-semibold mb-8 font-display"
            style={{ color: "#e2e8f0" }}
          >
            Your Data Journey
          </h3>
          <div className="flex flex-col md:flex-row items-center justify-center gap-4 md:gap-6">
            {[
              { label: "Submit URL", icon: "🌐", color: "#3b82f6" },
              { label: "Encrypted", icon: "🔒", color: "#22c55e" },
              { label: "Sanitized", icon: "🤖", color: "#8b5cf6" },
              { label: "AI Analysis", icon: "🧠", color: "#f59e0b" },
              { label: "Auto-Deleted", icon: "🗑️", color: "#ef4444" },
            ].map((step, i) => (
              <div key={step.label} className="flex items-center gap-4">
                <div className="flex flex-col items-center gap-2">
                  <div
                    className="w-14 h-14 rounded-xl flex items-center justify-center text-2xl"
                    style={{ background: `${step.color}10`, border: `1px solid ${step.color}20` }}
                  >
                    {step.icon}
                  </div>
                  <span
                    className="text-[11px] font-medium text-center"
                    style={{ color: step.color }}
                  >
                    {step.label}
                  </span>
                </div>
                {i < 4 && (
                  <div
                    className="hidden md:block w-8 h-[2px]"
                    style={{ background: "rgba(255,255,255,0.08)" }}
                  />
                )}
              </div>
            ))}
          </div>
        </div>
      </Reveal>

      {/* Feature Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-5">
        {BENEFITS.map((benefit, i) => {
          const Icon = benefit.icon;
          return (
            <Reveal key={i} delay={i * 0.07}>
              <div
                className="rounded-2xl p-6 h-full group"
                style={{
                  background: "rgba(255,255,255,0.02)",
                  border: "1px solid rgba(255,255,255,0.06)",
                  transition: "all 0.4s cubic-bezier(0.22,1,0.36,1)",
                }}
                onMouseEnter={(e) => {
                  const el = e.currentTarget;
                  el.style.borderColor = `${benefit.color}25`;
                  el.style.boxShadow = `0 8px 32px ${benefit.color}08`;
                  el.style.transform = "translateY(-2px)";
                }}
                onMouseLeave={(e) => {
                  const el = e.currentTarget;
                  el.style.borderColor = "rgba(255,255,255,0.06)";
                  el.style.boxShadow = "none";
                  el.style.transform = "translateY(0)";
                }}
              >
                <div
                  className="w-12 h-12 rounded-xl flex items-center justify-center mb-4"
                  style={{
                    background: `${benefit.color}10`,
                    border: `1px solid ${benefit.color}15`,
                  }}
                >
                  <Icon className="w-5 h-5" style={{ color: benefit.color }} />
                </div>
                <h3
                  className="text-[15px] font-semibold mb-2 font-display"
                  style={{ color: "#e2e8f0" }}
                >
                  {benefit.title}
                </h3>
                <p className="text-[13px] leading-[1.7]" style={{ color: "var(--text-secondary)" }}>
                  {benefit.desc}
                </p>
              </div>
            </Reveal>
          );
        })}
      </div>

      {/* Trust Statement */}
      <Reveal className="mt-14">
        <div
          className="rounded-2xl p-8 text-center"
          style={{
            background:
              "linear-gradient(135deg, rgba(37,99,235,0.06) 0%, rgba(124,58,237,0.06) 100%)",
            border: "1px solid rgba(37,99,235,0.12)",
          }}
        >
          <div className="flex flex-wrap justify-center gap-3 mb-6">
            {[
              { label: "AES-256 Encryption", color: "#06b6d4" },
              { label: "Auto-Delete After Scan", color: "#22c55e" },
              { label: "GDPR Compliant", color: "#8b5cf6" },
              { label: "Zero Data Sharing", color: "#f59e0b" },
            ].map((item) => (
              <span
                key={item.label}
                className="px-4 py-2 rounded-full text-[12px] font-medium"
                style={{
                  background: `${item.color}10`,
                  border: `1px solid ${item.color}20`,
                  color: item.color,
                }}
              >
                ✓ {item.label}
              </span>
            ))}
          </div>
          <p className="text-[14px] max-w-2xl mx-auto" style={{ color: "var(--text-secondary)" }}>
            We never store raw scan data longer than necessary. Credentials auto-expire. URLs are
            hashed before AI analysis. Your data stays yours.
          </p>
        </div>
      </Reveal>
    </LandingSection>
  );
}
