"use client";

import { useRef, useEffect, useState } from "react";
import { motion, useInView } from "framer-motion";
import {
  Activity,
  Brain,
  Shield,
  Bug,
  Globe,
  Eye,
  AlertTriangle,
  Code,
  FileText,
  Database,
} from "lucide-react";
import { LandingSection, SectionHeader, Reveal } from "./Primitives";

const EASE = [0.22, 1, 0.36, 1] as const;

function DashboardMock() {
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once: true, margin: "-60px" });
  const [activeTab, setActiveTab] = useState<"overview" | "scanners" | "report">("overview");
  const [scanProgress, setScanProgress] = useState(0);

  useEffect(() => {
    if (!inView) return;
    const interval = setInterval(() => {
      setScanProgress((p) => {
        if (p >= 100) return 100;
        return p + 2;
      });
    }, 80);
    return () => clearInterval(interval);
  }, [inView]);

  const tabs = [
    { id: "overview" as const, label: "Overview", icon: <Activity className="w-3.5 h-3.5" /> },
    { id: "scanners" as const, label: "Scanners", icon: <Shield className="w-3.5 h-3.5" /> },
    { id: "report" as const, label: "Report", icon: <FileText className="w-3.5 h-3.5" /> },
  ];

  const scannerStatus = [
    {
      name: "SQL Injection",
      status: "complete",
      findings: 2,
      icon: <Database className="w-3.5 h-3.5" />,
    },
    {
      name: "XSS Detection",
      status: "running",
      findings: 1,
      icon: <Code className="w-3.5 h-3.5" />,
    },
    {
      name: "CSRF Analysis",
      status: "complete",
      findings: 0,
      icon: <Shield className="w-3.5 h-3.5" />,
    },
    { name: "IDOR Scanner", status: "running", findings: 3, icon: <Eye className="w-3.5 h-3.5" /> },
    {
      name: "SSRF Probing",
      status: "queued",
      findings: 0,
      icon: <Globe className="w-3.5 h-3.5" />,
    },
    {
      name: "XXE Detection",
      status: "queued",
      findings: 0,
      icon: <AlertTriangle className="w-3.5 h-3.5" />,
    },
  ];

  const statusColors: Record<string, string> = {
    complete: "#22c55e",
    running: "#3b82f6",
    queued: "var(--text-dim)",
  };

  const reportItems = [
    {
      title: "SQL Injection in /api/users",
      severity: "Critical",
      cvss: "9.1",
      owasp: "A03:2021",
      status: "Verified",
    },
    {
      title: "Reflected XSS in /search",
      severity: "High",
      cvss: "7.5",
      owasp: "A03:2021",
      status: "Verified",
    },
    {
      title: "Open Redirect in /auth",
      severity: "Medium",
      cvss: "6.1",
      owasp: "A01:2021",
      status: "Pending",
    },
  ];

  return (
    <div ref={ref} className="relative">
      {/* Glow */}
      <div
        className="absolute inset-0 pointer-events-none opacity-30"
        style={{
          background:
            "radial-gradient(ellipse 60% 50% at 50% 50%, rgba(37,99,235,0.15), transparent 70%)",
        }}
      />

      <motion.div
        initial={{ opacity: 0, y: 40, scale: 0.95 }}
        animate={inView ? { opacity: 1, y: 0, scale: 1 } : {}}
        transition={{ duration: 0.9, delay: 0.15, ease: EASE }}
        className="relative rounded-2xl overflow-hidden"
        style={{
          background: "rgba(8,12,21,0.95)",
          border: "1px solid rgba(255,255,255,0.07)",
          boxShadow: "0 40px 100px rgba(0,0,0,0.5), 0 0 80px rgba(37,99,235,0.06)",
        }}
      >
        {/* Title bar */}
        <div
          className="flex items-center justify-between px-5 py-3"
          style={{ borderBottom: "1px solid rgba(255,255,255,0.06)" }}
        >
          <div className="flex items-center gap-3">
            <div className="flex gap-1.5">
              <span className="w-3 h-3 rounded-full" style={{ background: "#ef4444" }} />
              <span className="w-3 h-3 rounded-full" style={{ background: "#f59e0b" }} />
              <span className="w-3 h-3 rounded-full" style={{ background: "#22c55e" }} />
            </div>
            <span className="text-[11px] font-mono" style={{ color: "var(--text-dim)" }}>
              wardyn-console
            </span>
          </div>
          <div className="flex items-center gap-2">
            <span className="pulse-dot pulse-dot-success !w-[6px] !h-[6px]" />
            <span className="text-[10px] font-mono" style={{ color: "#22c55e" }}>
              Live
            </span>
          </div>
        </div>

        {/* Tabs */}
        <div
          className="flex gap-1 px-5 pt-3"
          style={{ borderBottom: "1px solid rgba(255,255,255,0.05)" }}
        >
          {tabs.map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className="flex items-center gap-1.5 px-3 py-2 rounded-t-lg text-[11px] font-medium transition-colors"
              style={{
                background: activeTab === tab.id ? "rgba(255,255,255,0.04)" : "transparent",
                color: activeTab === tab.id ? "#e2e8f0" : "var(--text-dim)",
                borderBottom: activeTab === tab.id ? "2px solid #2563eb" : "2px solid transparent",
              }}
            >
              {tab.icon}
              {tab.label}
            </button>
          ))}
        </div>

        {/* Content */}
        <div className="p-5 min-h-[320px]">
          {activeTab === "overview" && (
            <div className="space-y-4">
              {/* Progress */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <span
                    className="text-[12px] font-medium"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    Scan Progress
                  </span>
                  <span className="text-[11px] font-mono font-bold" style={{ color: "#3b82f6" }}>
                    {Math.min(scanProgress, 100)}%
                  </span>
                </div>
                <div
                  className="h-2 rounded-full overflow-hidden"
                  style={{ background: "rgba(255,255,255,0.06)" }}
                >
                  <motion.div
                    className="h-full rounded-full"
                    style={{
                      width: `${Math.min(scanProgress, 100)}%`,
                      background: "linear-gradient(90deg, #2563eb, #7c3aed)",
                    }}
                  />
                </div>
              </div>

              {/* Quick stats */}
              <div className="grid grid-cols-3 gap-3">
                {[
                  {
                    label: "Findings",
                    value: "6",
                    color: "#ef4444",
                    icon: <Bug className="w-4 h-4" />,
                  },
                  {
                    label: "AI Verified",
                    value: "4",
                    color: "#8b5cf6",
                    icon: <Brain className="w-4 h-4" />,
                  },
                  {
                    label: "Scanners",
                    value: "30/30",
                    color: "#22c55e",
                    icon: <Activity className="w-4 h-4" />,
                  },
                ].map((s, i) => (
                  <div
                    key={i}
                    className="rounded-xl p-3 text-center"
                    style={{
                      background: "rgba(255,255,255,0.03)",
                      border: "1px solid rgba(255,255,255,0.05)",
                    }}
                  >
                    <div
                      className="flex items-center justify-center gap-1.5 mb-1"
                      style={{ color: s.color }}
                    >
                      {s.icon}
                    </div>
                    <div
                      className="text-lg font-bold font-display"
                      style={{ color: s.color, letterSpacing: "-0.03em" }}
                    >
                      {s.value}
                    </div>
                    <div className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                      {s.label}
                    </div>
                  </div>
                ))}
              </div>

              {/* AI Status */}
              <div
                className="rounded-xl px-4 py-3 flex items-center gap-3"
                style={{
                  background: "rgba(139,92,246,0.06)",
                  border: "1px solid rgba(139,92,246,0.15)",
                }}
              >
                <Brain className="w-4 h-4 shrink-0" style={{ color: "#a78bfa" }} />
                <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                  AI analyzing 3 attack chains: SQLi → Data Exfiltration → PII exposure
                </span>
              </div>
            </div>
          )}

          {activeTab === "scanners" && (
            <div className="space-y-2">
              {scannerStatus.map((scanner, i) => (
                <div
                  key={i}
                  className="flex items-center gap-3 px-3 py-2.5 rounded-xl"
                  style={{
                    background: "rgba(255,255,255,0.02)",
                    border: "1px solid rgba(255,255,255,0.04)",
                  }}
                >
                  <span style={{ color: statusColors[scanner.status] }}>{scanner.icon}</span>
                  <span className="flex-1 text-[12px] font-medium" style={{ color: "#e2e8f0" }}>
                    {scanner.name}
                  </span>
                  <span
                    className="text-[10px] font-mono font-bold uppercase px-2 py-0.5 rounded"
                    style={{
                      color: statusColors[scanner.status],
                      background: `${statusColors[scanner.status]}10`,
                    }}
                  >
                    {scanner.status}
                  </span>
                  {scanner.findings > 0 && (
                    <span
                      className="text-[10px] font-bold px-1.5 py-0.5 rounded"
                      style={{ background: "rgba(239,68,68,0.1)", color: "#ef4444" }}
                    >
                      {scanner.findings}
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}

          {activeTab === "report" && (
            <div className="space-y-3">
              {reportItems.map((item, i) => (
                <div
                  key={i}
                  className="rounded-xl p-4"
                  style={{
                    background: "rgba(255,255,255,0.02)",
                    border: "1px solid rgba(255,255,255,0.05)",
                  }}
                >
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-[12px] font-semibold" style={{ color: "#e2e8f0" }}>
                      {item.title}
                    </span>
                    <span
                      className="text-[10px] font-bold px-2 py-0.5 rounded"
                      style={{
                        background:
                          item.severity === "Critical"
                            ? "rgba(239,68,68,0.12)"
                            : item.severity === "High"
                              ? "rgba(249,115,22,0.12)"
                              : "rgba(245,158,11,0.12)",
                        color:
                          item.severity === "Critical"
                            ? "#ef4444"
                            : item.severity === "High"
                              ? "#f97316"
                              : "#f59e0b",
                      }}
                    >
                      {item.severity}
                    </span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="text-[10px] font-mono" style={{ color: "var(--text-dim)" }}>
                      CVSS {item.cvss}
                    </span>
                    <span className="text-[10px] font-mono" style={{ color: "var(--text-dim)" }}>
                      {item.owasp}
                    </span>
                    <span
                      className="text-[10px] font-mono"
                      style={{ color: item.status === "Verified" ? "#22c55e" : "#f59e0b" }}
                    >
                      {item.status === "Verified" ? "✓ Verified" : "⏳ Pending"}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </motion.div>
    </div>
  );
}

export function ProductDemo() {
  return (
    <LandingSection id="product" dark>
      <SectionHeader
        label="Product"
        title="See Wardyn in action"
        description="A live look at how Wardyn scans, detects, and validates vulnerabilities with AI-powered precision."
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-12 lg:gap-16 items-center">
        <Reveal direction="left">
          <div className="space-y-8">
            <div>
              <h3
                className="font-bold font-display text-2xl mb-3"
                style={{ color: "#f1f5f9", letterSpacing: "-0.03em" }}
              >
                Real-time scanning dashboard
              </h3>
              <p className="text-[15px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                Watch 30+ security scanners work in parallel. Every finding is tracked, categorized,
                and AI-verified in real time.
              </p>
            </div>

            <div className="space-y-4">
              {[
                {
                  icon: <Activity className="w-4 h-4" />,
                  title: "30+ Parallel Scanners",
                  desc: "Running concurrently across all OWASP categories",
                  color: "#22c55e",
                },
                {
                  icon: <Brain className="w-4 h-4" />,
                  title: "AI Verification",
                  desc: "Every finding validated through multi-signal analysis",
                  color: "#8b5cf6",
                },
                {
                  icon: <FileText className="w-4 h-4" />,
                  title: "Actionable Reports",
                  desc: "CVSS scores, evidence, and remediation in one click",
                  color: "#3b82f6",
                },
              ].map((item, i) => (
                <div key={i} className="flex items-start gap-3">
                  <div
                    className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0 mt-0.5"
                    style={{ background: `${item.color}12`, border: `1px solid ${item.color}20` }}
                  >
                    <span style={{ color: item.color }}>{item.icon}</span>
                  </div>
                  <div>
                    <p className="text-[14px] font-semibold mb-0.5" style={{ color: "#e2e8f0" }}>
                      {item.title}
                    </p>
                    <p className="text-[13px]" style={{ color: "var(--text-secondary)" }}>
                      {item.desc}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </Reveal>

        <Reveal direction="right" delay={0.15}>
          <DashboardMock />
        </Reveal>
      </div>
    </LandingSection>
  );
}
