"use client";

import { LandingSection, SectionHeader, Reveal } from "./Primitives";

const CERTIFICATIONS = [
  {
    text: "SOC 2",
    title: "SOC 2 Type II",
    desc: "Enterprise-grade security controls audited by independent third party",
    color: "#06b6d4",
  },
  {
    text: "GDPR",
    title: "GDPR Ready",
    desc: "Full EU data protection compliance. Article 17 right to erasure supported",
    color: "#22c55e",
  },
  {
    text: "ISO",
    title: "ISO 27001",
    desc: "Information security management certified to international standards",
    color: "#8b5cf6",
  },
  {
    text: "CERT-In",
    title: "CERT-In Listed",
    desc: "Listed with Indian Computer Emergency Response Team",
    color: "#f59e0b",
  },
  {
    text: "NIST",
    title: "NIST Framework",
    desc: "Aligned with NIST Cybersecurity Framework for risk management",
    color: "#ef4444",
  },
  {
    text: "OWASP",
    title: "OWASP Top 10",
    desc: "Full coverage of all OWASP Top 10 vulnerability categories",
    color: "#3b82f6",
  },
];

export function Certifications() {
  return (
    <LandingSection id="security">
      <SectionHeader
        label="Compliance"
        title="Your data is safe with us"
        description="Enterprise-grade security and compliance certifications you can trust."
      />

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-5">
        {CERTIFICATIONS.map((cert, i) => (
          <Reveal key={i} delay={i * 0.07}>
            <div
              className="rounded-2xl p-6 text-center h-full group"
              style={{
                background: "rgba(255,255,255,0.02)",
                border: "1px solid rgba(255,255,255,0.06)",
                transition: "all 0.4s cubic-bezier(0.22,1,0.36,1)",
              }}
              onMouseEnter={(e) => {
                const el = e.currentTarget;
                el.style.borderColor = `${cert.color}30`;
                el.style.boxShadow = `0 12px 40px ${cert.color}10`;
                el.style.transform = "translateY(-3px)";
              }}
              onMouseLeave={(e) => {
                const el = e.currentTarget;
                el.style.borderColor = "rgba(255,255,255,0.06)";
                el.style.boxShadow = "none";
                el.style.transform = "translateY(0)";
              }}
            >
              <div
                className="w-14 h-14 rounded-xl flex items-center justify-center mx-auto mb-4 transition-all duration-300 group-hover:scale-110"
                style={{ background: `${cert.color}12`, border: `1px solid ${cert.color}20` }}
              >
                <span className="text-[10px] font-bold" style={{ color: cert.color }}>
                  {cert.text}
                </span>
              </div>
              <h3
                className="text-[13px] font-semibold mb-1.5 font-display"
                style={{ color: "#e2e8f0" }}
              >
                {cert.title}
              </h3>
              <p className="text-[11px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                {cert.desc}
              </p>
            </div>
          </Reveal>
        ))}
      </div>
    </LandingSection>
  );
}
