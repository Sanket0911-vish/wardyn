'use client';

import { useEffect, useState, useCallback, useMemo } from "react";
import {
  CheckCircle, AlertTriangle, Clock, Loader2, RefreshCw,
  Search, Plus, ExternalLink, Shield, Activity, Target,
  TrendingUp, AlertCircle, Zap,
} from "lucide-react";
import Link from "next/link";
import { useAuth } from "@/contexts/auth-context";
import { DataTable, type Column } from "@/app/components/dashboard/DataTable";
import { StatCard } from "@/app/components/dashboard/StatCard";

const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

const STATUS_CONFIG: Record<string, { label: string; color: string }> = {
  completed: { label: "Completed", color: "var(--success)" },
  failed: { label: "Failed", color: "var(--danger)" },
  scanning: { label: "Scanning", color: "var(--primary)" },
  crawling: { label: "Crawling", color: "var(--info)" },
  analyzing: { label: "Analyzing", color: "var(--purple)" },
  queued: { label: "Queued", color: "var(--text-dim)" },
};

const SEV_COLORS: Record<string, string> = {
  critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--sev-info)",
};

function totalSev(s: any) { return (s.critical || 0) + (s.high || 0) + (s.medium || 0) + (s.low || 0) + (s.info || 0); }

function timeAgo(iso: string) {
  const m = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (m < 1) return "Just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function scoreOf(s: any) {
  const penalty = (s.critical || 0) * 70 + (s.high || 0) * 30 + (s.medium || 0) * 8 + (s.low || 0) * 2;
  return Math.max(0, Math.min(100, 100 - penalty));
}

export default function ScansPage() {
  const { user } = useAuth();
  const [scans, setScans] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchScans = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    try {
      const token = await user.getIdToken();
      const res = await fetch(`/api/scans`, {
        headers: { Authorization: `Bearer ${token}` },
        credentials: "include",
      });
      if (res.ok) {
        const d = await res.json();
        setScans(Array.isArray(d) ? d : d.scans ?? []);
      }
    } catch {
      // Backend may be offline — show empty state
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => { fetchScans(); }, [fetchScans]);

  const stats = useMemo(() => {
    const total = scans.length;
    const running = scans.filter(s => ["scanning", "crawling", "analyzing", "queued"].includes(s.status)).length;
    const completed = scans.filter(s => s.status === "completed").length;
    const criticalFindings = scans.reduce((acc, s) => acc + ((s.severity_summary as any)?.critical || 0), 0);
    const completedScans = scans.filter(s => s.status === "completed");
    const avgScore = completedScans.length > 0
      ? Math.round(completedScans.reduce((acc, s) => acc + scoreOf(s.severity_summary || {}), 0) / completedScans.length)
      : 0;
    return { total, running, completed, criticalFindings, avgScore };
  }, [scans]);

  const columns: Column<any>[] = [
    { key: "target_url", label: "Target", sortable: true, render: (s) => (
      <div className="flex items-center gap-2.5">
        <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: "var(--primary-subtle)" }}>
          <span className="text-[11px] font-bold" style={{ color: "var(--primary)" }}>{(s.target_url || "?")[0]?.toUpperCase()}</span>
        </div>
        <div className="min-w-0">
          <p className="text-[13px] font-medium truncate" style={{ color: "var(--text-primary)" }}>{s.target_url}</p>
          <p className="text-[10px] font-mono truncate" style={{ color: "var(--text-dim)" }}>{s.scan_id?.slice(0, 8)}</p>
        </div>
      </div>
    )},
    { key: "status", label: "Status", sortable: true, render: (s) => {
      const st = STATUS_CONFIG[s.status] || STATUS_CONFIG.queued;
      return (
        <span className="chip" style={{ background: `${st.color}10`, color: st.color, border: `1px solid ${st.color}20` }}>
          {["scanning", "crawling", "analyzing"].includes(s.status) ? (
            <Loader2 className="w-3 h-3 animate-spin" />
          ) : s.status === "completed" ? (
            <CheckCircle className="w-3 h-3" />
          ) : s.status === "failed" ? (
            <AlertTriangle className="w-3 h-3" />
          ) : (
            <Clock className="w-3 h-3" />
          )}
          {st.label}
        </span>
      );
    }},
    { key: "severity_summary", label: "Findings", sortable: true, render: (s) => {
      if (s.status !== "completed") return <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>—</span>;
      const sev = s.severity_summary || {};
      return (
        <div className="flex items-center gap-1">
          {sev.critical > 0 && <span className="chip" style={{ background: `${SEV_COLORS.critical}10`, color: SEV_COLORS.critical, border: `1px solid ${SEV_COLORS.critical}20`, fontSize: 10 }}>{sev.critical}C</span>}
          {sev.high > 0 && <span className="chip" style={{ background: `${SEV_COLORS.high}10`, color: SEV_COLORS.high, border: `1px solid ${SEV_COLORS.high}20`, fontSize: 10 }}>{sev.high}H</span>}
          {sev.medium > 0 && <span className="chip" style={{ background: `${SEV_COLORS.medium}10`, color: SEV_COLORS.medium, border: `1px solid ${SEV_COLORS.medium}20`, fontSize: 10 }}>{sev.medium}M</span>}
          {sev.low > 0 && <span className="chip" style={{ background: `${SEV_COLORS.low}10`, color: SEV_COLORS.low, border: `1px solid ${SEV_COLORS.low}20`, fontSize: 10 }}>{sev.low}L</span>}
          {totalSev(sev) === 0 && <span className="chip badge-success" style={{ fontSize: 10 }}>Clean</span>}
        </div>
      );
    }},
    { key: "score", label: "Score", sortable: true, render: (s) => {
      if (s.status !== "completed") return <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>—</span>;
      const score = scoreOf(s.severity_summary || {});
      const color = score >= 90 ? "var(--success)" : score >= 75 ? "var(--info)" : score >= 60 ? "var(--warning)" : "var(--danger)";
      return <span className="text-[13px] font-bold font-mono" style={{ color }}>{score}</span>;
    }},
    { key: "scan_start", label: "Time", sortable: true, render: (s) => <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>{timeAgo(s.scan_start)}</span> },
    { key: "actions", label: "", render: (s) => (
      <a href={`/dashboard/scans/${s.scan_id}`} target="_blank" rel="noopener noreferrer" className="btn btn-xs btn-ghost">
        <ExternalLink className="w-3 h-3" />
      </a>
    )},
  ];

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[20px] font-bold" style={{ color: "var(--text-primary)" }}>Scans</h1>
          <p className="text-[13px] mt-0.5" style={{ color: "var(--text-muted)" }}>Monitor and manage your security scans</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={fetchScans} className="btn btn-sm btn-secondary">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          </button>
          <Link href="/dashboard/scans/new" className="btn btn-sm btn-primary">
            <Plus className="w-3.5 h-3.5" /> New Scan
          </Link>
        </div>
      </div>

      {/* Summary Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <StatCard
          title="Total Scans"
          value={stats.total}
          icon={Target}
          iconColor="var(--primary)"
          iconBg="var(--primary-subtle)"
        />
        <StatCard
          title="Running"
          value={stats.running}
          icon={Activity}
          iconColor="var(--purple)"
          iconBg="var(--purple-subtle)"
          subtitle={stats.running > 0 ? "In progress" : "All idle"}
        />
        <StatCard
          title="Completed"
          value={stats.completed}
          icon={CheckCircle}
          iconColor="var(--success)"
          iconBg="var(--success-subtle)"
        />
        <StatCard
          title="Critical"
          value={stats.criticalFindings}
          icon={AlertCircle}
          iconColor="var(--danger)"
          iconBg="var(--danger-subtle)"
          subtitle={stats.criticalFindings > 0 ? "Needs attention" : "All clear"}
        />
        <StatCard
          title="Avg Score"
          value={stats.avgScore}
          icon={Shield}
          iconColor={stats.avgScore >= 80 ? "var(--success)" : stats.avgScore >= 60 ? "var(--warning)" : "var(--danger)"}
          iconBg={stats.avgScore >= 80 ? "var(--success-subtle)" : stats.avgScore >= 60 ? "var(--warning-subtle)" : "var(--danger-subtle)"}
          subtitle="Out of 100"
        />
      </div>

      {loading ? (
        <div className="flex items-center justify-center py-20">
          <Loader2 className="w-6 h-6 animate-spin" style={{ color: "var(--primary)" }} />
        </div>
      ) : scans.length === 0 ? (
        /* Empty State */
        <div className="card flex flex-col items-center justify-center py-16 px-8 text-center">
          <div className="w-16 h-16 rounded-2xl flex items-center justify-center mb-5" style={{ background: "var(--primary-subtle)" }}>
            <Zap className="w-8 h-8" style={{ color: "var(--primary)" }} />
          </div>
          <h3 className="text-[17px] font-bold mb-2" style={{ color: "var(--text-primary)" }}>No scans yet</h3>
          <p className="text-[13px] max-w-md mb-6" style={{ color: "var(--text-muted)" }}>
            Start your first security scan to identify vulnerabilities, misconfigurations, and potential threats across your web applications.
          </p>
          <Link href="/dashboard/scans/new" className="btn btn-sm btn-primary">
            <Plus className="w-4 h-4" /> Start Your First Scan
          </Link>
        </div>
      ) : (
        <DataTable
          columns={columns}
          data={scans.map(s => ({ ...s, score: s.status === "completed" ? scoreOf(s.severity_summary || {}) : -1 }))}
          pageSize={15}
          searchable
          searchPlaceholder="Search by URL..."
          searchKey="target_url"
          emptyMessage="No scans match your search."
          emptyIcon={<Search className="w-8 h-8" style={{ color: "var(--text-dim)", opacity: 0.4 }} />}
        />
      )}
    </div>
  );
}
