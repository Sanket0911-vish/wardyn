'use client';

import { useEffect, useState, useCallback, useMemo } from "react";
import { motion } from "framer-motion";
import Link from "next/link";
import {
  Shield, BarChart3, AlertCircle, TrendingUp, Clock,
  Activity, Target, Brain, ArrowRight, Zap, Settings,
  LineChart, Info,
} from "lucide-react";
import {
  AreaChart, Area, BarChart, Bar,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell,
} from "recharts";
import { useAuth } from "@/contexts/auth-context";
import { StatCard } from "@/app/components/dashboard/StatCard";
import { DashboardSkeleton } from "@/app/components/dashboard/SkeletonLoader";

const EASE = [0.22, 1, 0.36, 1] as const;

function totalSev(s: any) {
  return (s?.critical || 0) + (s?.high || 0) + (s?.medium || 0) + (s?.low || 0) + (s?.info || 0);
}

function scoreOf(s: any) {
  const penalty = (s?.critical || 0) * 70 + (s?.high || 0) * 30 + (s?.medium || 0) * 8 + (s?.low || 0) * 2;
  return Math.max(0, Math.min(100, 100 - penalty));
}

function formatDuration(seconds: number) {
  if (seconds < 60) return `${Math.round(seconds)}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
  return `${Math.floor(seconds / 3600)}h ${Math.round((seconds % 3600) / 60)}m`;
}

/* ── EMPTY STATE ───────────────────────────────────────────────── */
function AnalyticsEmptyView() {
  return (
    <div className="space-y-5">
      {/* Header */}
      <motion.div
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, ease: EASE }}
      >
        <h1 className="text-[20px] font-bold" style={{ color: "var(--text-primary)" }}>Analytics</h1>
        <p className="text-[13px] mt-0.5" style={{ color: "var(--text-muted)" }}>
          Track security trends and scan performance over time.
        </p>
      </motion.div>

      {/* Summary Cards (disabled state) */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {[
          { title: "Security Score", icon: Shield, color: "var(--text-dim)", bg: "var(--bg-inset)", value: "—", subtitle: "No scan data yet" },
          { title: "Threat Trend", icon: TrendingUp, color: "var(--text-dim)", bg: "var(--bg-inset)", value: "—", subtitle: "Unavailable" },
          { title: "Avg Scan Time", icon: Clock, color: "var(--text-dim)", bg: "var(--bg-inset)", value: "—", subtitle: "No completed scans" },
          { title: "Critical Findings", icon: AlertCircle, color: "var(--text-dim)", bg: "var(--bg-inset)", value: "0", subtitle: "No vulnerabilities detected yet" },
        ].map((s, i) => (
          <motion.div
            key={s.title}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: i * 0.05 }}
            className="stat-card"
          >
            <div className="flex items-center gap-2 mb-2">
              <div className="w-8 h-8 rounded-lg flex items-center justify-center" style={{ background: s.bg }}>
                <s.icon className="w-4 h-4" style={{ color: s.color }} />
              </div>
            </div>
            <p className="text-[10px] font-medium uppercase tracking-wider" style={{ color: "var(--text-dim)" }}>{s.title}</p>
            <p className="text-[20px] font-bold mt-0.5" style={{ color: "var(--text-dim)", letterSpacing: "-0.03em" }}>{s.value}</p>
            <p className="text-[11px] mt-1" style={{ color: "var(--text-muted)" }}>{s.subtitle}</p>
          </motion.div>
        ))}
      </div>

      {/* Chart Empty State */}
      <motion.div
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.2 }}
        className="card"
      >
        <div className="flex flex-col items-center justify-center py-16 px-4 text-center">
          <div className="w-20 h-20 rounded-2xl flex items-center justify-center mb-5"
            style={{ background: "var(--bg-inset)", border: "1px solid var(--border-subtle)" }}
          >
            <LineChart className="w-9 h-9" style={{ color: "var(--text-dim)" }} />
          </div>
          <h3 className="text-[16px] font-bold mb-2" style={{ color: "var(--text-primary)" }}>
            No analytics available yet
          </h3>
          <p className="text-[13px] max-w-md mb-6" style={{ color: "var(--text-muted)" }}>
            Run your first scan to generate security trends, vulnerability insights, and historical comparisons.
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
        </div>
      </motion.div>

      {/* How Analytics Works */}
      <motion.div
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.3 }}
        className="card"
      >
        <div className="px-5 py-3.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
          <h3 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>How Analytics Works</h3>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-0">
          {[
            { icon: TrendingUp, label: "Track vulnerability trends", desc: "See how findings change over time" },
            { icon: BarChart3, label: "Measure scan performance", desc: "Duration, frequency, coverage metrics" },
            { icon: Shield, label: "Monitor security posture", desc: "Score trends and grade history" },
            { icon: Activity, label: "Compare historical results", desc: "Side-by-side scan comparisons" },
          ].map((item, i) => (
            <div key={i} className="flex items-start gap-3 p-5" style={{ borderRight: i < 3 ? "1px solid var(--border-subtle)" : "none" }}>
              <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: "var(--primary-subtle)" }}>
                <item.icon className="w-4 h-4" style={{ color: "var(--primary)" }} />
              </div>
              <div>
                <p className="text-[12px] font-medium mb-0.5" style={{ color: "var(--text-primary)" }}>{item.label}</p>
                <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>{item.desc}</p>
              </div>
            </div>
          ))}
        </div>
      </motion.div>
    </div>
  );
}

/* ── ACTIVE STATE ──────────────────────────────────────────────── */
function AnalyticsActiveView({ scans }: { scans: any[] }) {
  const stats = useMemo(() => {
    const completed = scans.filter(s => s.status === "completed");
    const total = scans.length;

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

    const avgDuration = completed.filter(s => s.scan_duration).reduce((acc, s) => acc + (s.scan_duration || 0), 0) / completed.filter(s => s.scan_duration).length;
    const severityDist = [
      { name: "Critical", value: allSev.critical, color: "var(--sev-critical)" },
      { name: "High", value: allSev.high, color: "var(--sev-high)" },
      { name: "Medium", value: allSev.medium, color: "var(--sev-medium)" },
      { name: "Low", value: allSev.low, color: "var(--sev-low)" },
      { name: "Info", value: allSev.info, color: "var(--sev-info)" },
    ].filter(d => d.value > 0);

    const monthBuckets: Record<string, { threats: number; score: number; count: number }> = {};
    completed.forEach(s => {
      if (!s.scan_start) return;
      const d = new Date(s.scan_start);
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
      if (!monthBuckets[key]) monthBuckets[key] = { threats: 0, score: 0, count: 0 };
      const sev = s.severity_summary || {};
      monthBuckets[key].threats += totalSev(sev);
      monthBuckets[key].score += scoreOf(sev);
      monthBuckets[key].count += 1;
    });
    const scoreTrend = Object.entries(monthBuckets).map(([month, v]) => ({
      month,
      threats: v.threats,
      score: Math.round(v.score / v.count),
    }));

    const uniqueTargets = new Set(scans.map(s => s.target_url).filter(Boolean)).size;
    const scanFrequency = total > 1 ? `${(total / Math.max(1, completed.length)).toFixed(1)}/scan` : "—";

    return { total, completed: completed.length, allSev, totalThreats, avgScore, avgDuration, severityDist, scoreTrend, uniqueTargets, scanFrequency };
  }, [scans]);

  return (
    <div className="space-y-5">
      {/* Header */}
      <motion.div
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, ease: EASE }}
        className="flex items-center justify-between flex-wrap gap-3"
      >
        <div>
          <h1 className="text-[20px] font-bold" style={{ color: "var(--text-primary)" }}>Analytics</h1>
          <p className="text-[13px] mt-0.5" style={{ color: "var(--text-muted)" }}>
            Track security trends and scan performance over time.
          </p>
        </div>
        <Link href="/dashboard/scans/new" className="btn btn-sm btn-primary">
          <Zap className="w-3.5 h-3.5" /> New Scan
        </Link>
      </motion.div>

      {/* Summary Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <StatCard title="Security Score" value={stats.avgScore} icon={Shield}
          iconColor={stats.avgScore >= 80 ? "var(--success)" : stats.avgScore >= 60 ? "var(--warning)" : "var(--danger)"}
          iconBg={stats.avgScore >= 80 ? "var(--success-subtle)" : stats.avgScore >= 60 ? "var(--warning-subtle)" : "var(--danger-subtle)"}
          subtitle="Avg across scans" delay={0} />
        <StatCard title="Threat Trend" value={stats.totalThreats} icon={TrendingUp}
          iconColor={stats.totalThreats > 0 ? "var(--danger)" : "var(--success)"}
          iconBg={stats.totalThreats > 0 ? "var(--danger-subtle)" : "var(--success-subtle)"}
          subtitle="Total findings" delay={0.05} />
        <StatCard title="Avg Scan Time" value={stats.avgDuration ? formatDuration(stats.avgDuration) : "—"} icon={Clock}
          iconColor="var(--purple)" iconBg="var(--purple-subtle)"
          subtitle="Per scan" delay={0.1} />
        <StatCard title="Critical Findings" value={stats.allSev.critical} icon={AlertCircle}
          iconColor={stats.allSev.critical > 0 ? "var(--danger)" : "var(--success)"}
          iconBg={stats.allSev.critical > 0 ? "var(--danger-subtle)" : "var(--success-subtle)"}
          subtitle={stats.allSev.critical > 0 ? "Needs attention" : "All clear"} delay={0.15} />
      </div>

      {/* Charts: Score Trend + Severity */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        <div className="card lg:col-span-2">
          <div className="flex items-center justify-between px-5 py-3.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
            <div>
              <h3 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>Security Score Trend</h3>
              <p className="text-[11px] mt-0.5" style={{ color: "var(--text-dim)" }}>Average score over time</p>
            </div>
          </div>
          <div className="p-5">
            {stats.scoreTrend.length > 0 ? (
              <ResponsiveContainer width="100%" height={260}>
                <AreaChart data={stats.scoreTrend}>
                  <defs>
                    <linearGradient id="gScore" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="var(--success)" stopOpacity={0.15} />
                      <stop offset="95%" stopColor="var(--success)" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" />
                  <XAxis dataKey="month" tick={{ fontSize: 11, fill: "var(--text-dim)" }} axisLine={false} tickLine={false} />
                  <YAxis domain={[0, 100]} tick={{ fontSize: 11, fill: "var(--text-dim)" }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={{ background: "var(--chart-tooltip-bg)", border: "1px solid var(--chart-tooltip-border)", borderRadius: 8, fontSize: 12, color: "var(--text-primary)" }} />
                  <Area type="monotone" dataKey="score" stroke="var(--success)" fill="url(#gScore)" strokeWidth={2} name="Score" />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex flex-col items-center justify-center py-10 text-center">
                <div className="w-12 h-12 rounded-xl flex items-center justify-center mb-3" style={{ background: "var(--bg-inset)" }}>
                  <LineChart className="w-6 h-6" style={{ color: "var(--text-dim)" }} />
                </div>
                <p className="text-[13px] font-medium mb-1" style={{ color: "var(--text-secondary)" }}>Not enough data for trends</p>
                <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>Complete more scans to see score trends over time.</p>
              </div>
            )}
          </div>
        </div>

        <div className="card">
          <div className="flex items-center justify-between px-5 py-3.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
            <div>
              <h3 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>Severity Distribution</h3>
              <p className="text-[11px] mt-0.5" style={{ color: "var(--text-dim)" }}>Findings by severity</p>
            </div>
          </div>
          <div className="p-5">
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
          </div>
        </div>
      </div>

      {/* Additional Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="card p-5 flex items-start gap-4">
          <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0" style={{ background: "var(--info-subtle)" }}>
            <Target className="w-5 h-5" style={{ color: "var(--info)" }} />
          </div>
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider mb-1" style={{ color: "var(--text-dim)" }}>Scan Frequency</p>
            <p className="text-[18px] font-bold" style={{ color: "var(--text-primary)", letterSpacing: "-0.03em" }}>{stats.total}</p>
            <p className="text-[11px] mt-0.5" style={{ color: "var(--text-muted)" }}>Total scans completed</p>
          </div>
        </div>
        <div className="card p-5 flex items-start gap-4">
          <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0" style={{ background: "var(--success-subtle)" }}>
            <Activity className="w-5 h-5" style={{ color: "var(--success)" }} />
          </div>
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider mb-1" style={{ color: "var(--text-dim)" }}>Coverage</p>
            <p className="text-[18px] font-bold" style={{ color: "var(--text-primary)", letterSpacing: "-0.03em" }}>{stats.uniqueTargets}</p>
            <p className="text-[11px] mt-0.5" style={{ color: "var(--text-muted)" }}>Unique targets scanned</p>
          </div>
        </div>
        <div className="card p-5 flex items-start gap-4">
          <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0" style={{ background: "var(--warning-subtle)" }}>
            <BarChart3 className="w-5 h-5" style={{ color: "var(--warning)" }} />
          </div>
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider mb-1" style={{ color: "var(--text-dim)" }}>Risk Trend</p>
            <p className="text-[18px] font-bold" style={{ color: "var(--text-primary)", letterSpacing: "-0.03em" }}>{stats.totalThreats}</p>
            <p className="text-[11px] mt-0.5" style={{ color: "var(--text-muted)" }}>Total threats across all scans</p>
          </div>
        </div>
      </div>
    </div>
  );
}

/* ── MAIN PAGE ─────────────────────────────────────────────────── */
export default function AnalyticsPage() {
  const { user } = useAuth();
  const [scans, setScans] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchScans = useCallback(async () => {
    if (!user) return;
    try {
      const token = await user.getIdToken();
      const res = await fetch(`/api/scans`, { headers: { Authorization: `Bearer ${token}` }, credentials: "include" });
      if (res.ok) { const d = await res.json(); setScans(Array.isArray(d) ? d : d.scans ?? []); }
    } catch {}
    finally { const timer = setTimeout(() => setLoading(false), 600); return () => clearTimeout(timer); }
  }, [user]);

  useEffect(() => { fetchScans(); }, [fetchScans]);

  if (loading) return <DashboardSkeleton />;

  return scans.length === 0
    ? <AnalyticsEmptyView />
    : <AnalyticsActiveView scans={scans} />;
}
