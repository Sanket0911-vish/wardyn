"use client";

import Link from "next/link";
import { ArrowRight, Shield } from "lucide-react";
import { LandingSection, Reveal, FloatingOrb } from "./Primitives";

export function CTA() {
  return (
    <LandingSection>
      <Reveal>
        <div
          className="text-center rounded-3xl px-8 py-20 md:px-16 md:py-24 relative overflow-hidden"
          style={{
            background:
              "linear-gradient(135deg, rgba(37,99,235,0.1) 0%, rgba(10,14,26,0.6) 50%, rgba(124,58,237,0.08) 100%)",
            border: "1px solid rgba(37,99,235,0.15)",
            boxShadow: "0 48px 100px rgba(0,0,0,0.4), inset 0 1px 0 rgba(255,255,255,0.04)",
          }}
        >
          <FloatingOrb
            size={400}
            color="rgba(37,99,235,0.1)"
            className="top-0 left-1/2 -translate-x-1/2 -translate-y-1/2"
          />

          <div className="relative z-10">
            <div
              className="inline-flex items-center justify-center w-16 h-16 rounded-2xl mb-8"
              style={{
                background: "linear-gradient(135deg, rgba(37,99,235,0.2), rgba(124,58,237,0.15))",
                border: "1px solid rgba(37,99,235,0.25)",
                boxShadow: "0 12px 40px rgba(37,99,235,0.2)",
              }}
            >
              <Shield className="w-7 h-7" style={{ color: "#60a5fa" }} />
            </div>

            <h2
              className="font-bold mb-5 font-display"
              style={{
                fontSize: "clamp(2rem, 4vw, 3rem)",
                color: "#f1f5f9",
                letterSpacing: "-0.035em",
                lineHeight: 1.1,
              }}
            >
              Ready to secure your application?
            </h2>

            <p
              className="text-lg mb-10 leading-relaxed max-w-md mx-auto"
              style={{ color: "var(--text-secondary)" }}
            >
              Start a scan in seconds. No configuration or setup required.
            </p>

            <div className="flex flex-col sm:flex-row items-center justify-center gap-4">
              <Link href="/login" className="btn btn-xl btn-primary">
                Get Started Free
                <ArrowRight className="w-5 h-5" />
              </Link>
              <span className="text-[13px]" style={{ color: "var(--text-dim)" }}>
                No credit card required · 5 free scans
              </span>
            </div>
          </div>
        </div>
      </Reveal>
    </LandingSection>
  );
}
