"use client";

import Link from "next/link";
import { ArrowRight, Check } from "lucide-react";
import { LandingSection, SectionHeader, Reveal, TiltCard } from "./Primitives";

const PLANS = [
  {
    name: "Free",
    price: "$0",
    desc: "Perfect for trying out automated security testing.",
    features: [
      "5 scans per month",
      "Quick scan policy",
      "Basic vulnerability report",
      "Email support",
    ],
    cta: "Get Started",
    popular: false,
    border: "rgba(255,255,255,0.06)",
    btnStyle: "btn-ghost",
  },
  {
    name: "Pro",
    price: "$99",
    period: "/month",
    desc: "For teams that need regular, thorough security testing.",
    features: [
      "50 scans per month",
      "All scan policies",
      "AI-powered analysis",
      "PDF & HTML reports",
      "Priority support",
      "Credential vault",
    ],
    cta: "Start Free Trial",
    popular: true,
    border: "rgba(37,99,235,0.3)",
    btnStyle: "btn-primary",
  },
  {
    name: "Enterprise",
    price: "$499",
    period: "/month",
    desc: "For organizations requiring compliance-grade security.",
    features: [
      "Unlimited scans",
      "Custom scan profiles",
      "Advanced AI rules",
      "SSO / SAML + RBAC",
      "Audit log export",
      "Dedicated support",
    ],
    cta: "Contact Sales",
    popular: false,
    border: "rgba(255,255,255,0.06)",
    btnStyle: "btn-accent",
  },
];

export function Pricing() {
  return (
    <LandingSection id="pricing" dark>
      <SectionHeader
        label="Pricing"
        title="Simple, transparent pricing"
        description="Start for free. Upgrade when you need more scans and advanced features."
      />

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 max-w-5xl mx-auto">
        {PLANS.map((plan, i) => (
          <Reveal key={i} delay={i * 0.1}>
            <TiltCard className="h-full">
              <div
                className="rounded-2xl p-8 relative h-full flex flex-col"
                style={{
                  background: plan.popular
                    ? "linear-gradient(135deg, rgba(37,99,235,0.12), rgba(124,58,237,0.06))"
                    : "rgba(255,255,255,0.02)",
                  border: `1px solid ${plan.border}`,
                  boxShadow: plan.popular
                    ? "0 16px 60px rgba(37,99,235,0.15)"
                    : "0 2px 8px rgba(0,0,0,0.15)",
                }}
              >
                {plan.popular && (
                  <div
                    className="absolute -top-3 left-1/2 -translate-x-1/2 px-5 py-1.5 rounded-full text-[10px] font-bold uppercase tracking-wider"
                    style={{
                      background: "linear-gradient(135deg,#2563eb,#7c3aed)",
                      color: "#fff",
                      boxShadow: "0 4px 20px rgba(37,99,235,0.4)",
                    }}
                  >
                    Most Popular
                  </div>
                )}

                <div className="mb-6">
                  <h3
                    className="font-semibold text-[17px] font-display mb-1"
                    style={{ color: "#e2e8f0" }}
                  >
                    {plan.name}
                  </h3>
                  <p className="text-[13px]" style={{ color: "var(--text-secondary)" }}>
                    {plan.desc}
                  </p>
                </div>

                <div className="mb-8">
                  <span
                    className="font-bold font-display"
                    style={{ fontSize: "2.8rem", color: "#f1f5f9", letterSpacing: "-0.04em" }}
                  >
                    {plan.price}
                  </span>
                  {plan.period && (
                    <span className="text-sm ml-1" style={{ color: "var(--text-dim)" }}>
                      {plan.period}
                    </span>
                  )}
                </div>

                <ul className="space-y-3 mb-8 flex-1">
                  {plan.features.map((f, j) => (
                    <li
                      key={j}
                      className="flex items-start gap-2.5 text-[13.5px]"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      <Check className="w-4 h-4 mt-0.5 shrink-0" style={{ color: "#22c55e" }} />
                      {f}
                    </li>
                  ))}
                </ul>

                <Link href="/login" className={`btn btn-lg w-full ${plan.btnStyle}`}>
                  {plan.cta}
                  <ArrowRight className="w-4 h-4" />
                </Link>
              </div>
            </TiltCard>
          </Reveal>
        ))}
      </div>
    </LandingSection>
  );
}
