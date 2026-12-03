"use client";

import { useRef, useEffect, useState } from "react";
import { motion, useInView } from "framer-motion";
import { Globe, Zap, Brain, FileText } from "lucide-react";
import { LandingSection, SectionHeader, Reveal } from "./Primitives";

const WORKFLOW_STEPS = [
  {
    n: "01",
    icon: Globe,
    title: "Target URL",
    desc: "Paste your URL and choose a scan policy",
    color: "#3b82f6",
    detail: "Quick · Standard · Deep",
  },
  {
    n: "02",
    icon: Zap,
    title: "30+ Scanners",
    desc: "Parallel vulnerability detection across all OWASP categories",
    color: "#22c55e",
    detail: "XSS · SQLi · CSRF · SSRF · IDOR · XXE",
  },
  {
    n: "03",
    icon: Brain,
    title: "AI Validation",
    desc: "AI verifies every finding with multi-signal analysis",
    color: "#8b5cf6",
    detail: "Attack chains · Exploitability · Confidence scoring",
  },
  {
    n: "04",
    icon: FileText,
    title: "Actionable Report",
    desc: "CVSS scores, evidence, and step-by-step remediation",
    color: "#f59e0b",
    detail: "PDF · HTML · JSON · CI/CD integration",
  },
];

function AnimatedPipeline() {
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once: true, margin: "-60px" });
  const [activeStep, setActiveStep] = useState(0);

  useEffect(() => {
    if (!inView) return;
    const interval = setInterval(() => {
      setActiveStep((s) => (s + 1) % WORKFLOW_STEPS.length);
    }, 2500);
    return () => clearInterval(interval);
  }, [inView]);

  return (
    <div ref={ref} className="relative">
      {/* Connection line */}
      <div
        className="hidden md:block absolute top-[52px] left-[calc(12.5%+2rem)] right-[calc(12.5%+2rem)] h-[2px]"
        style={{ background: "rgba(255,255,255,0.04)" }}
      />
      <div
        className="hidden md:block absolute top-[52px] left-[calc(12.5%+2rem)] h-[2px]"
        style={{
          background: "linear-gradient(90deg, #3b82f6, #8b5cf6)",
          width: inView ? `${((activeStep + 1) / WORKFLOW_STEPS.length) * 100}%` : "0%",
          transition: "width 0.8s cubic-bezier(0.22,1,0.36,1)",
          maxWidth: "calc(75% - 2rem)",
        }}
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        {WORKFLOW_STEPS.map((step, i) => {
          const Icon = step.icon;
          const isActive = i <= activeStep;
          const isCurrent = i === activeStep;

          return (
            <Reveal key={i} delay={i * 0.1}>
              <div className="relative text-center">
                {/* Node */}
                <motion.div
                  className="w-[104px] h-[104px] rounded-2xl mx-auto mb-5 flex items-center justify-center relative"
                  style={{
                    background: isActive ? `${step.color}12` : "rgba(255,255,255,0.03)",
                    border: `2px solid ${isActive ? `${step.color}40` : "rgba(255,255,255,0.06)"}`,
                    boxShadow: isCurrent ? `0 0 40px ${step.color}20` : "none",
                    transition: "all 0.5s ease",
                  }}
                  animate={isCurrent ? { scale: [1, 1.03, 1] } : {}}
                  transition={{ duration: 2, repeat: Infinity, ease: "easeInOut" }}
                >
                  <Icon
                    className="w-8 h-8"
                    style={{ color: isActive ? step.color : "var(--text-dim)" }}
                  />

                  {/* Step number */}
                  <span
                    className="absolute -top-2 -right-2 w-7 h-7 rounded-full flex items-center justify-center text-[10px] font-bold"
                    style={{
                      background: isActive ? step.color : "rgba(255,255,255,0.06)",
                      color: isActive ? "#fff" : "var(--text-dim)",
                      boxShadow: isCurrent ? `0 0 16px ${step.color}40` : "none",
                    }}
                  >
                    {step.n}
                  </span>

                  {/* Pulse ring for active */}
                  {isCurrent && (
                    <motion.div
                      className="absolute inset-0 rounded-2xl"
                      style={{ border: `2px solid ${step.color}` }}
                      animate={{ scale: [1, 1.15], opacity: [0.5, 0] }}
                      transition={{ duration: 2, repeat: Infinity }}
                    />
                  )}
                </motion.div>

                {/* Text */}
                <h3
                  className="font-semibold text-[16px] mb-1.5 font-display"
                  style={{ color: isActive ? "#e2e8f0" : "var(--text-muted)" }}
                >
                  {step.title}
                </h3>
                <p
                  className="text-[13px] leading-relaxed mb-2"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {step.desc}
                </p>
                <span
                  className="text-[10px] font-mono px-2 py-1 rounded-md inline-block"
                  style={{
                    background: isActive ? `${step.color}10` : "rgba(255,255,255,0.03)",
                    color: isActive ? step.color : "var(--text-dim)",
                  }}
                >
                  {step.detail}
                </span>
              </div>
            </Reveal>
          );
        })}
      </div>
    </div>
  );
}

export function AIWorkflow() {
  return (
    <LandingSection id="how-it-works">
      <SectionHeader
        label="How It Works"
        title="From URL to actionable report in minutes"
        description="A four-step pipeline that transforms raw URLs into verified, remediation-ready security reports."
      />

      <AnimatedPipeline />
    </LandingSection>
  );
}
