'use client';

import { useRef, useEffect, useState } from "react";
import Link from "next/link";
import { motion, useScroll, useTransform, useInView } from "framer-motion";
import {
  ArrowRight, ChevronRight, Shield, Brain, Globe, Bug,
  CheckCircle, Clock, Activity, Lock, Zap, Eye, AlertTriangle,
  BarChart3, FileText, Code, TrendingUp,
} from "lucide-react";
import { AnimatedCounter, FloatingOrb } from "./Primitives";

const EASE = [0.22, 1, 0.36, 1] as const;

/* ── Animated live dashboard mock ───────────────── */
function LiveDashboard() {
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once: true, margin: "-80px" });
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!inView) return;
    const interval = setInterval(() => setTick(t => t + 1), 2200);
    return () => clearInterval(interval);
  }, [inView]);

  const alerts = [
    { severity: "critical", title: "SQL Injection", endpoint: "/api/users", cvss: 9.1, time: "2s ago" },
    { severity: "high", title: "XSS Reflected", endpoint: "/search", cvss: 7.5, time: "8s ago" },
    { severity: "medium", title: "Open Redirect", endpoint: "/auth/callback", cvss: 6.1, time: "15s ago" },
    { severity: "low", title: "Info Disclosure", endpoint: "/api/health", cvss: 3.2, time: "22s ago" },
  ];

  const visibleAlerts = alerts.slice(0, Math.min(alerts.length, (tick % 5) + 1));

  const metrics = [
    { label: "Scanners Active", value: 30, icon: <Activity className="w-3.5 h-3.5" />, color: "#22c55e" },
    { label: "Findings", value: 12, icon: <Bug className="w-3.5 h-3.5" />, color: "#ef4444" },
    { label: "AI Verified", value: 8, icon: <Brain className="w-3.5 h-3.5" />, color: "#8b5cf6" },
    { label: "Coverage", value: 94, suffix: "%", icon: <Shield className="w-3.5 h-3.5" />, color: "#3b82f6" },
  ];

  const sevColors: Record<string, string> = {
    critical: "#ef4444",
    high: "#f97316",
    medium: "#f59e0b",
    low: "#22c55e",
  };

  return (
    <div ref={ref} className="relative w-full">
      {/* Glow behind */}
      <div className="absolute -inset-20 pointer-events-none opacity-40"
        style={{ background: "radial-gradient(ellipse 70% 60% at 50% 40%, rgba(37,99,235,0.12), transparent 70%)" }}
      />

      <motion.div
        initial={{ opacity: 0, y: 30, scale: 0.96 }}
        animate={inView ? { opacity: 1, y: 0, scale: 1 } : {}}
        transition={{ duration: 0.9, delay: 0.2, ease: EASE }}
        className="relative rounded-2xl overflow-hidden"
        style={{
          background: "rgba(8,12,21,0.95)",
          border: "1px solid rgba(255,255,255,0.07)",
          boxShadow: "0 32px 80px rgba(0,0,0,0.5), 0 0 60px rgba(37,99,235,0.08)",
        }}
      >
        {/* Title bar */}
        <div className="flex items-center justify-between px-5 py-3"
          style={{ borderBottom: "1px solid rgba(255,255,255,0.06)" }}
        >
          <div className="flex items-center gap-3">
            <div className="flex gap-1.5">
              <span className="w-3 h-3 rounded-full" style={{ background: "#ef4444" }} />
              <span className="w-3 h-3 rounded-full" style={{ background: "#f59e0b" }} />
              <span className="w-3 h-3 rounded-full" style={{ background: "#22c55e" }} />
            </div>
            <span className="text-[11px] font-mono" style={{ color: "var(--text-dim)" }}>wardyn-dashboard</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="pulse-dot pulse-dot-success !w-[6px] !h-[6px]" />
            <span className="text-[10px] font-mono" style={{ color: "#22c55e" }}>Scanning</span>
          </div>
        </div>

        <div className="p-5">
          {/* Metrics row */}
          <div className="grid grid-cols-4 gap-3 mb-5">
            {metrics.map((m, i) => (
              <motion.div
                key={m.label}
                initial={{ opacity: 0, y: 10 }}
                animate={inView ? { opacity: 1, y: 0 } : {}}
                transition={{ delay: 0.4 + i * 0.08, duration: 0.5 }}
                className="rounded-xl p-3"
                style={{ background: "rgba(255,255,255,0.03)", border: "1px solid rgba(255,255,255,0.05)" }}
              >
                <div className="flex items-center gap-1.5 mb-1.5">
                  <span style={{ color: m.color }}>{m.icon}</span>
                  <span className="text-[9px] font-medium" style={{ color: "var(--text-dim)" }}>{m.label}</span>
                </div>
                <div className="text-xl font-bold font-display" style={{ color: m.color, letterSpacing: "-0.03em" }}>
                  {m.value}<span className="text-[11px]">{m.suffix || ""}</span>
                </div>
              </motion.div>
            ))}
          </div>

          {/* Scan progress */}
          <div className="mb-5">
            <div className="flex items-center justify-between mb-2">
              <span className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>Scan Progress</span>
              <span className="text-[10px] font-mono" style={{ color: "#3b82f6" }}>78%</span>
            </div>
            <div className="h-2 rounded-full overflow-hidden" style={{ background: "rgba(255,255,255,0.06)" }}>
              <motion.div
                className="h-full rounded-full"
                initial={{ width: "0%" }}
                animate={inView ? { width: "78%" } : {}}
                transition={{ duration: 2, delay: 0.5, ease: EASE }}
                style={{ background: "linear-gradient(90deg, #2563eb, #7c3aed)" }}
              />
            </div>
          </div>

          {/* Live findings */}
          <div className="rounded-xl overflow-hidden" style={{ border: "1px solid rgba(255,255,255,0.05)" }}>
            <div className="px-4 py-2.5 flex items-center justify-between"
              style={{ background: "rgba(255,255,255,0.02)", borderBottom: "1px solid rgba(255,255,255,0.05)" }}
            >
              <span className="text-[11px] font-semibold" style={{ color: "var(--text-secondary)" }}>Live Findings</span>
              <span className="text-[10px] font-mono" style={{ color: "var(--text-dim)" }}>{visibleAlerts.length} of {alerts.length}</span>
            </div>
            <div className="divide-y" style={{ borderColor: "rgba(255,255,255,0.04)" }}>
              {visibleAlerts.map((alert, i) => (
                <motion.div
                  key={`${alert.endpoint}-${i}`}
                  initial={{ opacity: 0, x: -10 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ duration: 0.3 }}
                  className="px-4 py-2.5 flex items-center gap-3"
                  style={{ borderBottom: "1px solid rgba(255,255,255,0.04)" }}
                >
                  <div className="w-1.5 h-1.5 rounded-full shrink-0" style={{ background: sevColors[alert.severity] }} />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-[11px] font-semibold" style={{ color: "#e2e8f0" }}>{alert.title}</span>
                      <span className="text-[9px] px-1.5 py-0.5 rounded font-bold uppercase"
                        style={{ background: `${sevColors[alert.severity]}15`, color: sevColors[alert.severity] }}
                      >
                        {alert.severity}
                      </span>
                    </div>
                    <span className="text-[10px] font-mono" style={{ color: "var(--text-dim)" }}>{alert.endpoint}</span>
                  </div>
                  <div className="text-right shrink-0">
                    <div className="text-[11px] font-bold font-mono" style={{ color: sevColors[alert.severity] }}>CVSS {alert.cvss}</div>
                    <div className="text-[9px]" style={{ color: "var(--text-dim)" }}>{alert.time}</div>
                  </div>
                </motion.div>
              ))}
            </div>
          </div>

          {/* AI Status */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={inView ? { opacity: 1 } : {}}
            transition={{ delay: 1.5, duration: 0.5 }}
            className="mt-4 rounded-xl px-4 py-3 flex items-center gap-3"
            style={{ background: "rgba(139,92,246,0.06)", border: "1px solid rgba(139,92,246,0.15)" }}
          >
            <Brain className="w-4 h-4 shrink-0" style={{ color: "#a78bfa" }} />
            <div className="flex-1 min-w-0">
              <span className="text-[11px] font-semibold" style={{ color: "#c4b5fd" }}>AI Analysis: </span>
              <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                Mapping attack chains across 3 critical findings. Confidence: 94%
              </span>
            </div>
            <span className="text-[10px] font-mono" style={{ color: "#a78bfa" }}>running</span>
          </motion.div>
        </div>
      </motion.div>

      {/* Floating notification cards */}
      <motion.div
        initial={{ opacity: 0, x: -20, y: 20 }}
        animate={inView ? { opacity: 1, x: 0, y: 0 } : {}}
        transition={{ delay: 1, duration: 0.6 }}
        className="absolute -left-6 bottom-32 z-20 hidden lg:block animate-float"
        style={{ animationDelay: "0s" }}
      >
        <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-xl glass-strong"
          style={{ boxShadow: "0 8px 32px rgba(0,0,0,0.4)" }}
        >
          <div className="w-8 h-8 rounded-lg flex items-center justify-center"
            style={{ background: "rgba(239,68,68,0.15)", border: "1px solid rgba(239,68,68,0.25)" }}
          >
            <Bug className="w-4 h-4" style={{ color: "#ef4444" }} />
          </div>
          <div>
            <p className="text-[11px] font-bold" style={{ color: "#e2e8f0" }}>Critical Vuln Found</p>
            <p className="text-[9.5px]" style={{ color: "var(--text-dim)" }}>SQLi · /api/users · CVSS 9.1</p>
          </div>
        </div>
      </motion.div>

      <motion.div
        initial={{ opacity: 0, x: 20, y: -20 }}
        animate={inView ? { opacity: 1, x: 0, y: 0 } : {}}
        transition={{ delay: 1.3, duration: 0.6 }}
        className="absolute -right-4 top-20 z-20 hidden lg:block animate-float"
        style={{ animationDelay: "1.5s" }}
      >
        <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-xl glass-strong"
          style={{ boxShadow: "0 8px 32px rgba(0,0,0,0.4)" }}
        >
          <div className="w-8 h-8 rounded-lg flex items-center justify-center"
            style={{ background: "rgba(34,197,94,0.15)", border: "1px solid rgba(34,197,94,0.25)" }}
          >
            <CheckCircle className="w-4 h-4" style={{ color: "#22c55e" }} />
          </div>
          <div>
            <p className="text-[11px] font-bold" style={{ color: "#e2e8f0" }}>Scan Complete</p>
            <p className="text-[9.5px]" style={{ color: "var(--text-dim)" }}>12 findings · 8 AI-verified</p>
          </div>
        </div>
      </motion.div>

      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={inView ? { opacity: 1, y: 0 } : {}}
        transition={{ delay: 1.6, duration: 0.6 }}
        className="absolute -right-6 bottom-24 z-20 hidden sm:block animate-float"
        style={{ animationDelay: "3s" }}
      >
        <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-xl glass-strong"
          style={{ boxShadow: "0 8px 32px rgba(0,0,0,0.4)" }}
        >
          <div className="w-8 h-8 rounded-lg flex items-center justify-center"
            style={{ background: "rgba(37,99,235,0.15)", border: "1px solid rgba(37,99,235,0.25)" }}
          >
            <Clock className="w-4 h-4" style={{ color: "#3b82f6" }} />
          </div>
          <div>
            <p className="text-[11px] font-bold" style={{ color: "#e2e8f0" }}>4.2 min scan</p>
            <p className="text-[9.5px]" style={{ color: "var(--text-dim)" }}>Standard policy</p>
          </div>
        </div>
      </motion.div>
    </div>
  );
}

/* ── Stats bar ───────────────────────────────────── */
function StatsBar() {
  const stats = [
    { value: 99.2, suffix: "%", label: "Detection Accuracy", color: "#22c55e" },
    { value: 0.8, suffix: "%", label: "False Positive Rate", color: "#3b82f6" },
    { value: 10, suffix: "K+", label: "Scans Completed", color: "#8b5cf6" },
    { value: 50, suffix: "K+", label: "Vulnerabilities Found", color: "#f59e0b" },
  ];

  return (
    <div className="w-full max-w-[1440px] mx-auto px-6 lg:px-12 xl:px-16 mt-16">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {stats.map((s, i) => (
          <motion.div
            key={i}
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6, delay: 0.6 + i * 0.1, ease: EASE }}
            className="relative rounded-2xl p-6 text-center overflow-hidden group"
            style={{
              background: "rgba(255,255,255,0.02)",
              border: "1px solid rgba(255,255,255,0.06)",
              transition: "all 0.3s ease",
            }}
            onMouseEnter={e => {
              (e.currentTarget as HTMLDivElement).style.borderColor = `${s.color}30`;
              (e.currentTarget as HTMLDivElement).style.boxShadow = `0 8px 40px ${s.color}10`;
              (e.currentTarget as HTMLDivElement).style.transform = "translateY(-2px)";
            }}
            onMouseLeave={e => {
              (e.currentTarget as HTMLDivElement).style.borderColor = "rgba(255,255,255,0.06)";
              (e.currentTarget as HTMLDivElement).style.boxShadow = "none";
              (e.currentTarget as HTMLDivElement).style.transform = "translateY(0)";
            }}
          >
            <div className="absolute top-0 left-1/2 -translate-x-1/2 w-3/4 h-[1px] opacity-50"
              style={{ background: `linear-gradient(90deg,transparent,${s.color}40,transparent)` }}
            />
            <div className="text-3xl md:text-4xl font-bold font-display mb-1" style={{ color: s.color, letterSpacing: "-0.03em" }}>
              <AnimatedCounter to={s.value} decimals={s.value % 1 !== 0 ? 1 : 0} />
              <span style={{ fontSize: "1.3rem" }}>{s.suffix}</span>
            </div>
            <p className="text-[13px] font-medium" style={{ color: "var(--text-secondary)" }}>{s.label}</p>
          </motion.div>
        ))}
      </div>
    </div>
  );
}

/* ── Hero section ────────────────────────────────── */
export function Hero() {
  const sectionRef = useRef<HTMLElement>(null);
  const { scrollYProgress } = useScroll({
    target: sectionRef,
    offset: ["start start", "end start"],
  });
  const y = useTransform(scrollYProgress, [0, 1], [0, 150]);
  const opacity = useTransform(scrollYProgress, [0, 0.6], [1, 0]);

  return (
    <section ref={sectionRef} className="relative min-h-screen flex flex-col overflow-hidden">
      {/* Background layers */}
      <div className="absolute inset-0 grid-bg opacity-20 pointer-events-none" />
      <div className="absolute inset-0 pointer-events-none"
        style={{
          background: "radial-gradient(ellipse 80% 50% at 50% -10%, rgba(37,99,235,0.1), transparent 60%), radial-gradient(ellipse 50% 40% at 80% 100%, rgba(124,58,237,0.06), transparent 60%)",
        }}
      />

      {/* Ambient orbs */}
      <FloatingOrb size={500} color="rgba(37,99,235,0.08)" className="top-1/4 right-0 -translate-y-1/2" delay={0} />
      <FloatingOrb size={400} color="rgba(124,58,237,0.06)" className="top-2/3 -left-40" delay={2} />
      <FloatingOrb size={300} color="rgba(37,99,235,0.05)" className="bottom-0 right-1/4" delay={4} />

      {/* Main content */}
      <div className="relative z-10 flex-1 flex items-center pt-32 pb-12">
        <div className="w-full max-w-[1440px] mx-auto px-6 lg:px-12 xl:px-16">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-12 lg:gap-20 items-center">
            {/* Left: text */}
            <motion.div style={{ y, opacity }}>
              <motion.div
                initial={{ opacity: 0, y: -8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.5, ease: EASE }}
              >
                <span className="badge badge-primary mb-6 inline-flex">
                  <span className="pulse-dot !w-[6px] !h-[6px]" />
                  AI-Powered Security Testing
                </span>
              </motion.div>

              <motion.h1
                initial={{ opacity: 0, y: 24 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.8, delay: 0.08, ease: EASE }}
                className="font-bold font-display"
                style={{
                  fontSize: "clamp(2.8rem, 6vw, 4.8rem)",
                  lineHeight: 1.02,
                  letterSpacing: "-0.045em",
                  color: "#f1f5f9",
                  marginBottom: 32,
                }}
              >
                Enterprise AI,
                <br />
                <span className="gradient-text-primary">Protected by Wardyn</span>
              </motion.h1>

              <motion.p
                initial={{ opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.65, delay: 0.18, ease: EASE }}
                className="text-xl leading-relaxed max-w-lg"
                style={{ color: "var(--text-secondary)", marginBottom: 32 }}
              >
                The AI security platform that finds real vulnerabilities before attackers do.
                30+ scanners, AI validation, zero false positives.
              </motion.p>

              <motion.div
                initial={{ opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.55, delay: 0.28, ease: EASE }}
                style={{ marginBottom: 28 }}
              >
                {/* Desktop: side by side */}
                <div className="hidden sm:flex items-center gap-4">
                  <Link
                    href="/login"
                    aria-label="Get Started with Wardyn"
                    className="inline-flex items-center justify-center font-bold transition-all duration-200"
                    style={{
                      height: 48,
                      padding: "0 28px",
                      fontSize: 16,
                      borderRadius: 12,
                      background: "linear-gradient(135deg, #60a5fa, #3b82f6)",
                      color: "#fff",
                      textDecoration: "none",
                      gap: 8,
                      boxShadow: "0 4px 20px rgba(59,130,246,0.35)",
                      letterSpacing: "0.01em",
                      minWidth: 44,
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.transform = "translateY(-2px)";
                      e.currentTarget.style.boxShadow = "0 8px 32px rgba(59,130,246,0.5)";
                      e.currentTarget.style.background = "linear-gradient(135deg, #7bb9ff, #4b8dff)";
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.transform = "translateY(0)";
                      e.currentTarget.style.boxShadow = "0 4px 20px rgba(59,130,246,0.35)";
                      e.currentTarget.style.background = "linear-gradient(135deg, #60a5fa, #3b82f6)";
                    }}
                    onMouseDown={(e) => { e.currentTarget.style.transform = "translateY(0) scale(0.98)"; }}
                    onMouseUp={(e) => { e.currentTarget.style.transform = "translateY(-2px)"; }}
                  >
                    Get Started
                    <ArrowRight className="w-5 h-5" />
                  </Link>
                  <a
                    href="#how-it-works"
                    aria-label="Book a demo of Wardyn"
                    className="inline-flex items-center justify-center font-semibold transition-all duration-200"
                    style={{
                      height: 48,
                      padding: "0 24px",
                      fontSize: 15,
                      borderRadius: 12,
                      background: "transparent",
                      color: "rgba(255,255,255,0.85)",
                      border: "1px solid rgba(255,255,255,0.18)",
                      textDecoration: "none",
                      gap: 6,
                      minWidth: 44,
                      letterSpacing: "0.01em",
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.background = "rgba(255,255,255,0.06)";
                      e.currentTarget.style.borderColor = "rgba(255,255,255,0.35)";
                      e.currentTarget.style.color = "#fff";
                      e.currentTarget.style.transform = "translateY(-2px)";
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.background = "transparent";
                      e.currentTarget.style.borderColor = "rgba(255,255,255,0.18)";
                      e.currentTarget.style.color = "rgba(255,255,255,0.85)";
                      e.currentTarget.style.transform = "translateY(0)";
                    }}
                  >
                    Book Demo
                    <ChevronRight className="w-4 h-4" />
                  </a>
                </div>
                {/* Mobile: stacked, full width */}
                <div className="flex sm:hidden flex-col gap-3">
                  <Link
                    href="/login"
                    aria-label="Get Started with Wardyn"
                    className="inline-flex items-center justify-center font-bold transition-all duration-200 w-full"
                    style={{
                      height: 48,
                      padding: "0 28px",
                      fontSize: 16,
                      borderRadius: 12,
                      background: "linear-gradient(135deg, #60a5fa, #3b82f6)",
                      color: "#fff",
                      textDecoration: "none",
                      gap: 8,
                      boxShadow: "0 4px 20px rgba(59,130,246,0.35)",
                      minWidth: 44,
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.background = "linear-gradient(135deg, #7bb9ff, #4b8dff)";
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.background = "linear-gradient(135deg, #60a5fa, #3b82f6)";
                    }}
                  >
                    Get Started
                    <ArrowRight className="w-5 h-5" />
                  </Link>
                  <a
                    href="#how-it-works"
                    aria-label="Book a demo of Wardyn"
                    className="inline-flex items-center justify-center font-semibold transition-all duration-200 w-full"
                    style={{
                      height: 48,
                      padding: "0 24px",
                      fontSize: 15,
                      borderRadius: 12,
                      background: "transparent",
                      color: "rgba(255,255,255,0.85)",
                      border: "1px solid rgba(255,255,255,0.18)",
                      textDecoration: "none",
                      gap: 6,
                      minWidth: 44,
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.background = "rgba(255,255,255,0.06)";
                      e.currentTarget.style.borderColor = "rgba(255,255,255,0.35)";
                      e.currentTarget.style.color = "#fff";
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.background = "transparent";
                      e.currentTarget.style.borderColor = "rgba(255,255,255,0.18)";
                      e.currentTarget.style.color = "rgba(255,255,255,0.85)";
                    }}
                  >
                    Book Demo
                    <ChevronRight className="w-4 h-4" />
                  </a>
                </div>
              </motion.div>

              <motion.div
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.5, delay: 0.38, ease: EASE }}
                className="flex flex-wrap items-center gap-5"
              >
                <div className="flex items-center gap-2">
                  <CheckCircle className="w-4 h-4" style={{ color: "#22c55e" }} />
                  <span className="text-[14px] font-medium" style={{ color: "#bbf7d0" }}>
                    Free for authorized testing
                  </span>
                </div>
                <span className="w-px h-4" style={{ background: "rgba(255,255,255,0.12)" }} />
                <div className="flex items-center gap-2">
                  <Lock className="w-4 h-4" style={{ color: "#22c55e" }} />
                  <span className="text-[14px] font-medium" style={{ color: "#bbf7d0" }}>AES-256</span>
                </div>
                <span className="w-px h-4" style={{ background: "rgba(255,255,255,0.12)" }} />
                <div className="flex items-center gap-2">
                  <Shield className="w-4 h-4" style={{ color: "#60a5fa" }} />
                  <span className="text-[14px] font-medium" style={{ color: "#bfdbfe" }}>GDPR</span>
                </div>
              </motion.div>
            </motion.div>

            {/* Right: dashboard */}
            <div className="relative">
              <LiveDashboard />
            </div>
          </div>
        </div>
      </div>

      {/* Stats at bottom */}
      <div className="relative z-10">
        <StatsBar />
      </div>
    </section>
  );
}
