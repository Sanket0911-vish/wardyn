'use client';

import { useEffect, useState, useCallback, useMemo } from "react";
import { motion } from "framer-motion";
import Link from "next/link";
import {
  Shield, Radar, Zap, Brain, Activity, CheckCircle,
  ArrowRight, Lock, Server, Globe, Target, AlertCircle,
  RefreshCw, Plus, Clock, Code, Users, Sparkles,
  Settings, ExternalLink, FolderOpen,
} from "lucide-react";
import {
  AreaChart, Area, BarChart, Bar,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell,
} from "recharts";
import { useAuth } from "@/contexts/auth-context";
import { StatCard } from "@/app/components/dashboard/StatCard";
import { Breadcrumbs } from "@/app/components/dashboard/Breadcrumbs";
import { DashboardSkeleton } from "@/app/components/dashboard/SkeletonLoader";
import { EmptyState } from "@/app/components/dashboard/EmptyState";

const EASE = [0.22, 1, 0.36, 1] as const;

function totalSev(s: any) {
  return (s?.critical || 0) + (s?.high || 0) + (s?.medium || 0) + (s?.low || 0) + (s?.info || 0);
}

function scoreOf(s: any) {
  const penalty = (s?.critical || 0) * 70 + (s?.high || 0) * 30 + (s?.medium || 0) * 8 + (s?.low || 0) * 2;
  return Math.max(0, Math.min(100, 100 - penalty));
}

function timeAgo(iso: string) {
  const m = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (m < 1) return "Just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

const SEV_COLORS: Record<string, string> = {
  critical: "var(--sev-critical)", high: "var(--sev-high)",
  medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--sev-info)",
};

const sevColor: Record<string, string> = {
  critical: "var(--sev-critical)", high: "var(--sev-high)",
  medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--sev-info)",
};

/* ── Card wrapper (same as before) ───────────────────────────── */
function Card({ title, subtitle, children, action, className = "" }: {
  title: string; subtitle?: string; children: React.ReactNode; action?: React.ReactNode; className?: string;
}) {
  return (
    <div className={`card ${className}`}>
      <div className="flex items-center justify-between px-5 py-3.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
        <div>
          <h3 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>{title}</h3>
          {subtitle && <p className="text-[11px] mt-0.5" style={{ color: "var(--text-dim)" }}>{subtitle}</p>}
        </div>
        {action}
      </div>
      <div className="p-5">{children}</div>
    </div>
  );
}

/* ── EMPTY STATE: First-time / onboarding view ───────────────── */
function OnboardingView({ name, scanCount }: { name: string; scanCount: number }) {
  const steps = [
    { num: 1, title: "Connect your application", desc: "Link your GitHub repo, Docker image, or enter a URL to scan.", icon: Code, status: "pending" as const, action: "Connect" },
    { num: 2, title: "Run first scan", desc: "Start a DAST scan against your target. Typically takes 2-5 minutes.", icon: Zap, status: "pending" as const, action: "Start Scan" },
    { num: 3, title: "Review results", desc: "See every verified vulnerability with exploit paths and remediation steps.", icon: Shield, status: "locked" as const, action: null },
  ];

  const checklistItems = [
    { label: "Complete profile", done: false },
    { label: "Connect project", done: false },
    { label: "Add API key", done: false },
    { label: "Run first scan", done: false },
    { label: "Invite teammate", done: false },
  ];

  const doneCount = checklistItems.filter(i => i.done).length;

  return (
    <div className="space-y-6">
      <Breadcrumbs items={[{ label: "Overview" }]} />

      {/* Welcome */}
      <motion.div
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5, ease: EASE }}
      >
        <h1 className="text-[24px] font-bold mb-2" style={{ color: "var(--text-primary)", letterSpacing: "-0.03em" }}>
          Welcome to Wardyn{name ? `, ${name}` : ""}
        </h1>
        <p className="text-[14px]" style={{ color: "var(--text-muted)" }}>
          Your workspace is ready. Start a scan to generate your security insights.
        </p>
      </motion.div>

      {/* Two-column layout: main content + checklist */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Main: Empty state hero + onboarding cards */}
        <div className="lg:col-span-2 space-y-5">
          {/* Empty state hero */}
          <motion.div
            initial={{ opacity: 0, y: 16, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            transition={{ duration: 0.5, delay: 0.1, ease: EASE }}
            className="rounded-xl p-8 text-center relative overflow-hidden"
            style={{ background: "var(--bg-card)", border: "1px solid var(--border)" }}
          >
            <div className="absolute inset-0 pointer-events-none opacity-[0.03]" style={{ background: "radial-gradient(ellipse 60% 40% at 50% 40%, var(--primary), transparent)" }} />
            <div className="relative z-10 flex flex-col items-center">
              <div className="w-20 h-20 rounded-2xl flex items-center justify-center mb-5"
                style={{ background: "var(--primary-subtle)", border: "1px solid var(--primary-glow)" }}
              >
                <Shield className="w-10 h-10" style={{ color: "var(--primary)" }} />
              </div>
              <h2 className="text-[18px] font-bold mb-2" style={{ color: "var(--text-primary)" }}>Your first scan awaits</h2>
              <p className="text-[13px] max-w-md mb-6" style={{ color: "var(--text-muted)" }}>
                Run a DAST scan against your web app to discover vulnerabilities, misconfigurations, and security risks before attackers do.
              </p>
              <div className="flex items-center gap-3">
                <Link href="/dashboard/scans/new"
                  className="inline-flex items-center gap-2 text-[14px] font-semibold text-white px-6 py-3 rounded-xl transition-all duration-200"
                  style={{ background: "var(--gradient-primary)", boxShadow: "var(--shadow-glow, 0 2px 16px rgba(96,165,250,0.25))" }}
                  onMouseEnter={e => { e.currentTarget.style.transform = "translateY(-1px)"; e.currentTarget.style.boxShadow = "var(--shadow-lg)"; }}
                  onMouseLeave={e => { e.currentTarget.style.transform = "translateY(0)"; e.currentTarget.style.boxShadow = "var(--shadow-glow)"; }}
                >
                  <Zap className="w-4 h-4" /> Start First Scan
                </Link>
                <Link href="/dashboard/settings"
                  className="inline-flex items-center gap-2 text-[13px] font-medium px-5 py-3 rounded-xl transition-all duration-200"
                  style={{ background: "var(--bg-inset)", border: "1px solid var(--border)", color: "var(--text-secondary)" }}
                  onMouseEnter={e => { e.currentTarget.style.background = "var(--bg-card-hover)"; e.currentTarget.style.borderColor = "var(--border-medium)"; }}
                  onMouseLeave={e => { e.currentTarget.style.background = "var(--bg-inset)"; e.currentTarget.style.borderColor = "var(--border)"; }}
                >
                  <Settings className="w-4 h-4" /> Connect Project
                </Link>
              </div>
              <p className="text-[11px] mt-4" style={{ color: "var(--text-dim)" }}>
                Estimated time: 2&ndash;5 minutes
              </p>
            </div>
          </motion.div>

          {/* 3 onboarding cards */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            {steps.map((step, i) => (
              <motion.div
                key={step.num}
                initial={{ opacity: 0, y: 16 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.4, delay: 0.2 + i * 0.08, ease: EASE }}
                className="rounded-xl p-5 relative overflow-hidden"
                style={{ background: "var(--bg-card)", border: `1px solid ${step.status === "locked" ? "var(--border-subtle)" : "var(--border)"}` }}
              >
                <div className="flex items-center gap-3 mb-3">
                  <div className="w-9 h-9 rounded-lg flex items-center justify-center"
                    style={{
                      background: step.status === "locked" ? "var(--bg-inset)" : "var(--primary-subtle)",
                      border: `1px solid ${step.status === "locked" ? "var(--border-subtle)" : "var(--primary-glow)"}`,
                    }}
                  >
                    <step.icon className="w-4.5 h-4.5"
                      style={{ color: step.status === "locked" ? "var(--text-dim)" : "var(--primary)" }}
                    />
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="w-5 h-5 rounded-full flex items-center justify-center text-[10px] font-bold"
                      style={{ background: step.status === "locked" ? "var(--bg-inset)" : "var(--primary)", color: "#fff" }}
                    >
                      {step.num}
                    </span>
                    {step.status === "locked" && <Lock className="w-3 h-3" style={{ color: "var(--text-dim)" }} />}
                  </div>
                </div>
                <h3 className="text-[13px] font-semibold mb-1" style={{ color: "var(--text-primary)" }}>{step.title}</h3>
                <p className="text-[11px] mb-4" style={{ color: "var(--text-muted)" }}>{step.desc}</p>
                {step.action ? (
                  <Link href={step.num === 1 ? "/dashboard/settings" : "/dashboard/scans/new"}
                    className="inline-flex items-center gap-1.5 text-[11px] font-semibold px-3 py-1.5 rounded-lg transition-all duration-200"
                    style={{ background: "var(--primary)", color: "#fff" }}
                    onMouseEnter={e => { e.currentTarget.style.opacity = "0.9"; }}
                    onMouseLeave={e => { e.currentTarget.style.opacity = "1"; }}
                  >
                    {step.action} <ArrowRight className="w-3 h-3" />
                  </Link>
                ) : (
                  <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>
                    Locked until scan completes
                  </span>
                )}
              </motion.div>
            ))}
          </div>
        </div>

        {/* Right: Getting Started Checklist */}
        <motion.div
          initial={{ opacity: 0, x: 16 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.5, delay: 0.25, ease: EASE }}
          className="rounded-xl p-5 h-fit"
          style={{ background: "var(--bg-card)", border: "1px solid var(--border)" }}
        >
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>Getting Started</h3>
            <Sparkles className="w-4 h-4" style={{ color: "var(--primary)" }} />
          </div>

          {/* Progress */}
          <div className="mb-4">
            <div className="flex items-center justify-between mb-1.5">
              <span className="text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>Progress</span>
              <span className="text-[11px] font-bold" style={{ color: "var(--text-dim)" }}>{doneCount}/{checklistItems.length}</span>
            </div>
            <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--bg-inset)" }}>
              <motion.div
                className="h-full rounded-full"
                initial={{ width: 0 }}
                animate={{ width: `${(doneCount / checklistItems.length) * 100}%` }}
                style={{ background: "var(--gradient-primary)" }}
              />
            </div>
          </div>

          <ul className="space-y-2.5">
            {checklistItems.map((item, i) => (
              <li key={i} className="flex items-center gap-3">
                <div className="w-4 h-4 rounded flex items-center justify-center shrink-0"
                  style={{
                    background: item.done ? "var(--primary)" : "var(--bg-inset)",
                    border: `1.5px solid ${item.done ? "var(--primary)" : "var(--border-medium)"}`,
                    transition: "all 200ms ease",
                  }}
                >
                  {item.done && <CheckCircle className="w-3 h-3 text-white" />}
                </div>
                <span className="text-[12px]" style={{ color: item.done ? "var(--text-primary)" : "var(--text-muted)" }}>
                  {item.label}
                </span>
              </li>
            ))}
          </ul>
        </motion.div>
      </div>
    </div>
  );
}

/* ── ACTIVE STATE: Real data from scans ──────────────────────── */
function ActiveView({ scans }: { scans: any[] }) {
  const stats = useMemo(() => {
    const total = scans.length;
    const completed = scans.filter(s => s.status === "completed");
    const running = scans.filter(s => ["scanning", "crawling", "analyzing", "queued"].includes(s.status)).length;

    const allSev = completed.reduce((acc, s) => {
      const sev = s.severity_summary || {};
      acc.critical += sev.critical || 0;
      acc.high += sev.high || 0;
      acc.medium += sev.medium || 0;
      acc.low += sev.low || 0;
      acc.info += sev.info || 0;
      return acc;
    }, { critical: 0, high: 0, medium: 0, low: 0, info: 0 });

    const totalThreats = allSev.critical + allSev.high + allSev.medium + allSev.low + allSev.info;
    const avgScore = completed.length > 0
      ? Math.round(completed.reduce((acc, s) => acc + scoreOf(s.severity_summary || {}), 0) / completed.length)
      : 0;
    const uniqueTargets = new Set(scans.map(s => s.target_url).filter(Boolean)).size;

    const totalCritical = allSev.critical;

    // Group completed scans by month for trend chart
    const monthBuckets: Record<string, { threats: number; blocked: number; critical: number }> = {};
    completed.forEach(s => {
      if (!s.scan_start) return;
      const d = new Date(s.scan_start);
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
      if (!monthBuckets[key]) monthBuckets[key] = { threats: 0, blocked: 0, critical: 0 };
      const sev = s.severity_summary || {};
      monthBuckets[key].threats += totalSev(sev);
      monthBuckets[key].blocked += totalSev(sev);
      monthBuckets[key].critical += sev.critical || 0;
    });
    const threatTrend = Object.entries(monthBuckets).map(([month, v]) => ({ month, ...v }));

    // Severity distribution for pie
    const severityDist = [
      { name: "Critical", value: allSev.critical, color: "var(--sev-critical)" },
      { name: "High", value: allSev.high, color: "var(--sev-high)" },
      { name: "Medium", value: allSev.medium, color: "var(--sev-medium)" },
      { name: "Low", value: allSev.low, color: "var(--sev-low)" },
      { name: "Info", value: allSev.info, color: "var(--sev-info)" },
    ].filter(d => d.value > 0);

    // Latest scans for recent threats display
    const recentScans = [...scans]
      .sort((a, b) => new Date(b.scan_start || 0).getTime() - new Date(a.scan_start || 0).getTime())
      .slice(0, 6);

    return { total, completed: completed.length, running, allSev, totalThreats, avgScore, uniqueTargets, totalCritical, threatTrend, severityDist, recentScans };
  }, [scans]);

  const { user } = useAuth();
  const name = user?.displayName?.split(" ")[0] ?? user?.email?.split("@")[0] ?? "there";

  return (
    <div className="space-y-5">
      <Breadcrumbs items={[{ label: "Overview" }]} />

      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <motion.h1
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            className="text-[20px] font-bold"
            style={{ color: "var(--text-primary)" }}
          >
            Welcome back, <span style={{ color: "var(--primary)" }}>{name}</span>
          </motion.h1>
          <p className="text-[13px] mt-0.5" style={{ color: "var(--text-muted)" }}>
            Here&apos;s your security overview based on {stats.total} scan{stats.total !== 1 ? "s" : ""}.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-[11px] font-mono" style={{ color: "var(--text-dim)" }}>
            {new Date().toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric" })}
          </span>
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg" style={{ background: "var(--success-subtle)", border: "1px solid var(--success-strong)" }}>
            <span className="pulse-dot pulse-dot-success !w-[6px] !h-[6px]" />
            <span className="text-[11px] font-semibold" style={{ color: "var(--success)" }}>All Systems Operational</span>
          </div>
        </div>
      </div>

      {/* Stat Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-3">
        <StatCard title="Security Score" value={stats.avgScore} icon={Shield}
          iconColor={stats.avgScore >= 80 ? "var(--success)" : stats.avgScore >= 60 ? "var(--warning)" : "var(--danger)"}
          iconBg={stats.avgScore >= 80 ? "var(--success-subtle)" : stats.avgScore >= 60 ? "var(--warning-subtle)" : "var(--danger-subtle)"}
          subtitle="Avg across scans" delay={0} />
        <StatCard title="Threats Found" value={stats.totalThreats} icon={Radar}
          iconColor={stats.totalThreats > 0 ? "var(--danger)" : "var(--success)"}
          iconBg={stats.totalThreats > 0 ? "var(--danger-subtle)" : "var(--success-subtle)"}
          subtitle="Total findings" delay={0.05} />
        <StatCard title="Assets" value={stats.uniqueTargets} icon={Globe}
          iconColor="var(--purple)" iconBg="var(--purple-subtle)"
          subtitle="Targets scanned" delay={0.1} />
        <StatCard title="Scans Run" value={stats.total} icon={Target}
          iconColor="var(--cyan)" iconBg="var(--cyan-subtle)"
          subtitle={stats.running > 0 ? `${stats.running} in progress` : "All idle"} delay={0.15} />
        <StatCard title="Critical" value={stats.allSev.critical} icon={AlertCircle}
          iconColor={stats.allSev.critical > 0 ? "var(--danger)" : "var(--success)"}
          iconBg={stats.allSev.critical > 0 ? "var(--danger-subtle)" : "var(--success-subtle)"}
          subtitle={stats.allSev.critical > 0 ? "Needs attention" : "All clear"} delay={0.2} />
        <StatCard title="High" value={stats.allSev.high} icon={Zap}
          iconColor={stats.allSev.high > 0 ? "var(--sev-high)" : "var(--success)"}
          iconBg={stats.allSev.high > 0 ? "var(--sev-high-bg)" : "var(--success-subtle)"}
          subtitle="Findings" delay={0.25} />
        <StatCard title="Completed" value={stats.completed} icon={CheckCircle}
          iconColor="var(--success)" iconBg="var(--success-subtle)"
          subtitle="Scans finished" delay={0.3} />
        <StatCard title="In Progress" value={stats.running} icon={Activity}
          iconColor={stats.running > 0 ? "var(--purple)" : "var(--text-dim)"}
          iconBg={stats.running > 0 ? "var(--purple-subtle)" : "var(--bg-inset)"}
          subtitle={stats.running > 0 ? "Scanning" : "Idle"} delay={0.35} />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        <Card title="Threat Trend" subtitle="Findings over time" className="lg:col-span-2"
          action={stats.threatTrend.length > 0 ? <Link href="/dashboard/analytics" className="btn btn-xs btn-ghost">View All</Link> : undefined}
        >
          {stats.threatTrend.length > 0 ? (
            <ResponsiveContainer width="100%" height={240}>
              <AreaChart data={stats.threatTrend}>
                <defs>
                  <linearGradient id="gThreats" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--danger)" stopOpacity={0.15} />
                    <stop offset="95%" stopColor="var(--danger)" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gBlocked" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--success)" stopOpacity={0.15} />
                    <stop offset="95%" stopColor="var(--success)" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" />
                <XAxis dataKey="month" tick={{ fontSize: 11, fill: "var(--text-dim)" }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fontSize: 11, fill: "var(--text-dim)" }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ background: "var(--chart-tooltip-bg)", border: "1px solid var(--chart-tooltip-border)", borderRadius: 8, fontSize: 12, color: "var(--text-primary)" }} />
                <Area type="monotone" dataKey="blocked" stroke="var(--success)" fill="url(#gBlocked)" strokeWidth={2} name="Findings" />
                <Area type="monotone" dataKey="critical" stroke="var(--danger)" fill="url(#gThreats)" strokeWidth={2} name="Critical" />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <div className="flex flex-col items-center justify-center py-10 text-center">
              <div className="w-12 h-12 rounded-xl flex items-center justify-center mb-3" style={{ background: "var(--bg-inset)" }}>
                <BarChart className="w-6 h-6" style={{ color: "var(--text-dim)" }} />
              </div>
              <p className="text-[13px] font-medium mb-1" style={{ color: "var(--text-secondary)" }}>No trend data yet</p>
              <p className="text-[11px] mb-3" style={{ color: "var(--text-dim)" }}>Complete more scans to see threat trends over time.</p>
              <Link href="/dashboard/scans/new" className="btn btn-sm btn-primary">
                <Plus className="w-3.5 h-3.5" /> Run Scan
              </Link>
            </div>
          )}
        </Card>

        <Card title="Severity Distribution" subtitle="Findings by severity">
          {stats.severityDist.length > 0 ? (
            <div className="flex flex-col items-center">
              <ResponsiveContainer width="100%" height={180}>
                <PieChart>
                  <Pie data={stats.severityDist} cx="50%" cy="50%" innerRadius={50} outerRadius={70}
                    dataKey="value" paddingAngle={3}
                  >
                    {stats.severityDist.map((entry, i) => (
                      <Cell key={i} fill={entry.color} stroke="transparent" />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ background: "var(--chart-tooltip-bg)", border: "1px solid var(--chart-tooltip-border)", borderRadius: 8, fontSize: 12, color: "var(--text-primary)" }} />
                </PieChart>
              </ResponsiveContainer>
              <div className="flex flex-wrap gap-3 justify-center mt-1">
                {stats.severityDist.map(d => (
                  <div key={d.name} className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-sm" style={{ background: d.color }} />
                    <span className="text-[10px]" style={{ color: "var(--text-dim)" }}>{d.name} ({d.value})</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center py-10 text-center">
              <div className="w-12 h-12 rounded-xl flex items-center justify-center mb-3" style={{ background: "var(--bg-inset)" }}>
                <PieChart className="w-6 h-6" style={{ color: "var(--text-dim)" }} />
              </div>
              <p className="text-[13px] font-medium mb-1" style={{ color: "var(--text-secondary)" }}>No findings yet</p>
              <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>Run a scan to see severity distribution.</p>
            </div>
          )}
        </Card>
      </div>

      {/* Recent Scans */}
      <Card title="Recent Scans" subtitle="Latest scan activity"
        action={<Link href="/dashboard/scans" className="btn btn-xs btn-ghost">View All</Link>}
      >
        {stats.recentScans.length > 0 ? (
          <div className="space-y-1">
            {stats.recentScans.map((s) => {
              const sev = s.severity_summary || {};
              const score = s.status === "completed" ? scoreOf(sev) : null;
              const color = score != null ? (score >= 90 ? "var(--success)" : score >= 75 ? "var(--info)" : score >= 60 ? "var(--warning)" : "var(--danger)") : "var(--text-dim)";
              return (
                <div key={s.scan_id} className="flex items-center gap-3 px-3 py-2.5 rounded-lg transition-colors"
                  onMouseEnter={e => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
                  onMouseLeave={e => { e.currentTarget.style.background = "transparent"; }}
                >
                  <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: "var(--primary-subtle)" }}>
                    <span className="text-[10px] font-bold" style={{ color: "var(--primary)" }}>{(s.target_url || "?")[0]?.toUpperCase()}</span>
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="text-[12px] font-medium truncate" style={{ color: "var(--text-primary)" }}>{s.target_url || "Untitled"}</p>
                    <p className="text-[10px] font-mono truncate" style={{ color: "var(--text-dim)" }}>{s.scan_id?.slice(0, 8) || "—"}</p>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {sev.critical > 0 && <span className="chip" style={{ background: `${SEV_COLORS.critical}10`, color: SEV_COLORS.critical, border: `1px solid ${SEV_COLORS.critical}20`, fontSize: 10 }}>{sev.critical}C</span>}
                    {sev.high > 0 && <span className="chip" style={{ background: `${SEV_COLORS.high}10`, color: SEV_COLORS.high, border: `1px solid ${SEV_COLORS.high}20`, fontSize: 10 }}>{sev.high}H</span>}
                    {sev.medium > 0 && <span className="chip" style={{ background: `${SEV_COLORS.medium}10`, color: SEV_COLORS.medium, border: `1px solid ${SEV_COLORS.medium}20`, fontSize: 10 }}>{sev.medium}M</span>}
                  </div>
                  {score != null && (
                    <span className="text-[12px] font-bold font-mono" style={{ color, minWidth: 28, textAlign: "right" }}>{score}</span>
                  )}
                  <span className="text-[10px] shrink-0" style={{ color: "var(--text-dim)", minWidth: 40, textAlign: "right" }}>
                    {s.scan_start ? timeAgo(s.scan_start) : "—"}
                  </span>
                  <Link href={`/dashboard/scans/${s.scan_id}`} className="shrink-0">
                    <ExternalLink className="w-3 h-3" style={{ color: "var(--text-dim)" }} />
                  </Link>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="flex flex-col items-center justify-center py-10 text-center">
            <div className="w-12 h-12 rounded-xl flex items-center justify-center mb-3" style={{ background: "var(--bg-inset)" }}>
              <FolderOpen className="w-6 h-6" style={{ color: "var(--text-dim)" }} />
            </div>
            <p className="text-[13px] font-medium mb-1" style={{ color: "var(--text-secondary)" }}>No scans yet</p>
            <p className="text-[11px] mb-3" style={{ color: "var(--text-dim)" }}>Once your first scan finishes, it will appear here.</p>
            <Link href="/dashboard/scans/new" className="btn btn-sm btn-primary">
              <Plus className="w-3.5 h-3.5" /> Run First Scan
            </Link>
          </div>
        )}
      </Card>

      {/* Refresh */}
      <div className="flex items-center justify-center gap-2 py-2">
        <RefreshCw className="w-3 h-3" style={{ color: "var(--text-dim)" }} />
        <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>
          {scans.length} scan{scans.length !== 1 ? "s" : ""} &middot; Last updated: {new Date().toLocaleTimeString()}
        </span>
      </div>
    </div>
  );
}

/* ── MAIN PAGE ───────────────────────────────────────────────── */
export default function OverviewPage() {
  const { user, loading } = useAuth();
  const [scans, setScans] = useState<any[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  const fetchScans = useCallback(async () => {
    if (!user) return;
    try {
      const token = await user.getIdToken();
      const res = await fetch(`/api/scans`, { headers: { Authorization: `Bearer ${token}` }, credentials: "include" });
      if (res.ok) { const d = await res.json(); setScans(Array.isArray(d) ? d : d.scans ?? []); }
    } catch {}
  }, [user]);

  useEffect(() => {
    fetchScans();
    const timer = setTimeout(() => setIsLoading(false), 800);
    return () => clearTimeout(timer);
  }, [fetchScans]);

  const name = loading ? "" : (user?.displayName?.split(" ")[0] ?? user?.email?.split("@")[0] ?? "there");

  if (isLoading) return <DashboardSkeleton />;

  return scans.length === 0
    ? <OnboardingView name={name} scanCount={scans.length} />
    : <ActiveView scans={scans} />;
}
