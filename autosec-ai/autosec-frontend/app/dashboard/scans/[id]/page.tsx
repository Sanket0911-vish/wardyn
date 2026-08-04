'use client';

import { useEffect, useState, useCallback, use } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  ArrowLeft, RefreshCw, Loader2, CheckCircle, AlertTriangle,
  Clock, Globe, Shield, ExternalLink, Download, FileText,
  Activity, Bug, Eye, Lock, Key, Database, Fingerprint,
  Code, Brain, Wifi, ChevronRight, ArrowRight,
} from "lucide-react";
import Link from "next/link";
import { useAuth } from "@/contexts/auth-context";

const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

const STATUS_CONFIG: Record<string, { label: string; color: string; bg: string }> = {
  completed: { label: "Completed", color: "var(--success)", bg: "var(--success-subtle)" },
  failed: { label: "Failed", color: "var(--danger)", bg: "var(--danger-subtle)" },
  scanning: { label: "Scanning", color: "var(--primary)", bg: "var(--primary-subtle)" },
  crawling: { label: "Crawling", color: "var(--info)", bg: "var(--info-subtle)" },
  analyzing: { label: "Analyzing", color: "var(--purple)", bg: "var(--purple-subtle)" },
  queued: { label: "Queued", color: "var(--text-dim)", bg: "var(--text-dim-subtle)" },
  preparing: { label: "Preparing", color: "var(--warning)", bg: "var(--warning-subtle)" },
};

const PHASES = [
  { id: "queued", label: "Queued", icon: Clock },
  { id: "crawling", label: "Crawling", icon: Globe },
  { id: "scanning", label: "Scanning", icon: Shield },
  { id: "analyzing", label: "Analyzing", icon: Brain },
  { id: "completed", label: "Complete", icon: CheckCircle },
];

const SEV_COLORS: Record<string, string> = {
  critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--primary)",
};

const MODULE_ICONS: Record<string, any> = {
  owasp: Bug, headers: Shield, ssl: Lock, cookies: Eye, auth: Key,
  sensitive: Database, tech: Fingerprint, js: Code, ai: Brain, ports: Wifi,
};

function scoreOf(s: any) {
  const penalty = (s.critical || 0) * 70 + (s.high || 0) * 30 + (s.medium || 0) * 8 + (s.low || 0) * 2;
  return Math.max(0, Math.min(100, 100 - penalty));
}

function totalSev(s: any) {
  return (s.critical || 0) + (s.high || 0) + (s.medium || 0) + (s.low || 0) + (s.info || 0);
}

function timeAgo(iso: string) {
  const m = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (m < 1) return "Just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function duration(start: string, end?: string) {
  const ms = (end ? new Date(end) : new Date()).getTime() - new Date(start).getTime();
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m ${s % 60}s`;
}

export default function ScanTrackPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const { user } = useAuth();
  const [scan, setScan] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchScan = useCallback(async () => {
    if (!user) return;
    try {
      const token = await user.getIdToken();
      const res = await fetch(`/api/scan/${id}`, {
        headers: { Authorization: `Bearer ${token}` },
        credentials: "include",
      });
      if (res.ok) {
        const data = await res.json();
        setScan(data);
        setError(null);
      } else if (res.status === 404) {
        setError("Scan not found");
      } else {
        setError("Failed to load scan");
      }
    } catch {
      setError("Backend offline — retrying...");
    } finally {
      setLoading(false);
    }
  }, [user, id]);

  useEffect(() => { fetchScan(); }, [fetchScan]);

  // Auto-refresh while scan is active
  useEffect(() => {
    if (!scan || ["completed", "failed"].includes(scan.status)) return;
    const interval = setInterval(fetchScan, 3000);
    return () => clearInterval(interval);
  }, [scan, fetchScan]);

  const isActive = scan && !["completed", "failed"].includes(scan.status);
  const st = STATUS_CONFIG[scan?.status] || STATUS_CONFIG.queued;
  const score = scan ? scoreOf(scan.severity_summary || {}) : 0;
  const sev = scan?.severity_summary || {};
  const currentPhaseIndex = PHASES.findIndex((p) => p.id === scan?.status);
  const progress = scan?.status === "completed" ? 100 : scan?.status === "failed" ? 100 : Math.max(5, ((currentPhaseIndex + 1) / PHASES.length) * 100);

  if (loading) {
    return (
      <div className="flex items-center justify-center py-32">
        <Loader2 className="w-8 h-8 animate-spin" style={{ color: "var(--primary)" }} />
      </div>
    );
  }

  if (error && !scan) {
    return (
      <div className="flex flex-col items-center justify-center py-32 text-center">
        <AlertTriangle className="w-12 h-12 mb-4" style={{ color: "var(--text-dim)" }} />
        <h2 className="text-[16px] font-bold mb-2" style={{ color: "var(--text-primary)" }}>{error}</h2>
        <Link href="/dashboard/scans" className="btn btn-sm btn-primary mt-4">
          <ArrowLeft className="w-4 h-4" /> Back to Scans
        </Link>
      </div>
    );
  }

  return (
    <div className="mx-auto space-y-6" style={{ maxWidth: 1000 }}>
      {/* Header */}
      <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Link href="/dashboard/scans" className="btn btn-sm btn-ghost">
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-[20px] font-bold" style={{ color: "var(--text-primary)" }}>Scan Progress</h1>
              <span className="chip" style={{ background: st.bg, color: st.color, border: `1px solid ${st.color}20` }}>
                {isActive && <Loader2 className="w-3 h-3 animate-spin" />}
                {!isActive && scan?.status === "completed" && <CheckCircle className="w-3 h-3" />}
                {!isActive && scan?.status === "failed" && <AlertTriangle className="w-3 h-3" />}
                {isActive || scan?.status === "queued" ? <Clock className="w-3 h-3" /> : null}
                {st.label}
              </span>
            </div>
            <p className="text-[12px] mt-0.5 font-mono" style={{ color: "var(--text-dim)" }}>ID: {id}</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {isActive && (
            <button onClick={fetchScan} className="btn btn-sm btn-secondary">
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            </button>
          )}
          {scan?.status === "completed" && (
            <Link href={`/dashboard/reports`} className="btn btn-sm btn-secondary">
              <FileText className="w-3.5 h-3.5" /> Reports
            </Link>
          )}
        </div>
      </motion.div>

      {/* Progress Bar */}
      <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.05 }}>
        <div className="card p-5">
          <div className="relative h-2 rounded-full overflow-hidden" style={{ background: "var(--border)" }}>
            <motion.div
              className="absolute inset-y-0 left-0 rounded-full"
              style={{ background: scan?.status === "failed" ? "var(--danger)" : "var(--primary)" }}
              initial={{ width: 0 }}
              animate={{ width: `${progress}%` }}
              transition={{ duration: 0.5 }}
            />
          </div>
          <div className="flex items-center justify-between mt-4">
            {PHASES.map((phase, i) => {
              const Icon = phase.icon;
              const isDone = currentPhaseIndex > i || scan?.status === "completed";
              const isCurrent = currentPhaseIndex === i;
              const isFailed = scan?.status === "failed" && i === currentPhaseIndex;
              return (
                <div key={phase.id} className="flex flex-col items-center gap-1.5">
                  <div
                    className="w-9 h-9 rounded-full flex items-center justify-center transition-all"
                    style={{
                      background: isDone || isCurrent ? "var(--primary)" : isFailed ? "var(--danger)" : "var(--border)",
                      boxShadow: isCurrent ? "0 0 0 4px var(--primary-subtle)" : "none",
                    }}
                  >
                    {isDone ? (
                      <CheckCircle className="w-4 h-4 text-white" />
                    ) : isFailed ? (
                      <AlertTriangle className="w-4 h-4 text-white" />
                    ) : (
                      <Icon className="w-4 h-4" style={{ color: isCurrent ? "#fff" : "var(--text-dim)" }} />
                    )}
                  </div>
                  <span className="text-[10px] font-medium" style={{ color: isCurrent ? "var(--primary)" : isDone ? "var(--success)" : "var(--text-dim)" }}>
                    {phase.label}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </motion.div>

      {/* Active Scan Animation */}
      <AnimatePresence>
        {isActive && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: "auto" }}
            exit={{ opacity: 0, height: 0 }}
          >
            <div className="card p-6 text-center">
              <div className="relative w-20 h-20 mx-auto mb-4">
                <div className="absolute inset-0 rounded-full" style={{ background: `${st.color}10` }} />
                <div className="absolute inset-0 flex items-center justify-center">
                  <Activity className="w-9 h-9" style={{ color: st.color }} />
                </div>
                <motion.div
                  className="absolute inset-0 rounded-full"
                  style={{ borderWidth: "2px", borderStyle: "solid", borderColor: st.color, borderTopColor: "transparent" }}
                  animate={{ rotate: 360 }}
                  transition={{ duration: 1.5, repeat: Infinity, ease: "linear" }}
                />
              </div>
              <p className="text-[15px] font-semibold mb-1" style={{ color: "var(--text-primary)" }}>
                {st.label}...
              </p>
              <p className="text-[12px]" style={{ color: "var(--text-muted)" }}>
                {scan?.status === "crawling" && "Discovering pages and endpoints..."}
                {scan?.status === "scanning" && "Running vulnerability checks..."}
                {scan?.status === "analyzing" && "AI analyzing findings..."}
                {scan?.status === "queued" && "Waiting to start..."}
                {scan?.status === "preparing" && "Setting up scan environment..."}
              </p>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Scan Details Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Target */}
        <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.1 }}>
          <div className="card p-4">
            <div className="flex items-center gap-2 mb-3">
              <Globe className="w-4 h-4" style={{ color: "var(--primary)" }} />
              <span className="text-[12px] font-semibold" style={{ color: "var(--text-primary)" }}>Target</span>
            </div>
            <a
              href={scan?.target_url}
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center gap-2 text-[13px] font-medium hover:underline"
              style={{ color: "var(--primary)" }}
            >
              {scan?.target_url}
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </motion.div>

        {/* Timing */}
        <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.15 }}>
          <div className="card p-4">
            <div className="flex items-center gap-2 mb-3">
              <Clock className="w-4 h-4" style={{ color: "var(--primary)" }} />
              <span className="text-[12px] font-semibold" style={{ color: "var(--text-primary)" }}>Timing</span>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>Started</span>
                <span className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  {scan?.scan_start ? timeAgo(scan.scan_start) : "—"}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>Duration</span>
                <span className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  {scan?.scan_start ? duration(scan.scan_start, scan.scan_end) : "—"}
                </span>
              </div>
            </div>
          </div>
        </motion.div>

        {/* Modules */}
        <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.2 }}>
          <div className="card p-4">
            <div className="flex items-center gap-2 mb-3">
              <Shield className="w-4 h-4" style={{ color: "var(--primary)" }} />
              <span className="text-[12px] font-semibold" style={{ color: "var(--text-primary)" }}>Modules</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(scan?.modules || []).map((modId: string) => {
                const Icon = MODULE_ICONS[modId] || Shield;
                return (
                  <span key={modId} className="chip" style={{ background: "var(--primary-subtle)", color: "var(--primary)", fontSize: 10, padding: "2px 6px" }}>
                    <Icon className="w-3 h-3 mr-1" />{modId}
                  </span>
                );
              })}
              {(!scan?.modules || scan.modules.length === 0) && (
                <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>No modules info</span>
              )}
            </div>
          </div>
        </motion.div>

        {/* Score */}
        <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.25 }}>
          <div className="card p-4">
            <div className="flex items-center gap-2 mb-3">
              <Shield className="w-4 h-4" style={{ color: "var(--primary)" }} />
              <span className="text-[12px] font-semibold" style={{ color: "var(--text-primary)" }}>Security Score</span>
            </div>
            {scan?.status === "completed" ? (
              <div className="flex items-center gap-3">
                <div className="relative w-14 h-14">
                  <svg className="w-14 h-14 -rotate-90" viewBox="0 0 56 56">
                    <circle cx="28" cy="28" r="24" fill="none" stroke="var(--border)" strokeWidth="4" />
                    <circle
                      cx="28" cy="28" r="24" fill="none"
                      stroke={score >= 80 ? "var(--success)" : score >= 60 ? "var(--warning)" : "var(--danger)"}
                      strokeWidth="4"
                      strokeDasharray={`${(score / 100) * 150.8} 150.8`}
                      strokeLinecap="round"
                    />
                  </svg>
                  <div className="absolute inset-0 flex items-center justify-center">
                    <span className="text-[14px] font-bold font-mono" style={{ color: "var(--text-primary)" }}>{score}</span>
                  </div>
                </div>
                <div>
                  <p className="text-[12px] font-medium" style={{ color: score >= 80 ? "var(--success)" : score >= 60 ? "var(--warning)" : "var(--danger)" }}>
                    {score >= 90 ? "Excellent" : score >= 80 ? "Good" : score >= 60 ? "Fair" : score >= 40 ? "Poor" : "Critical"}
                  </p>
                  <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>{totalSev(sev)} findings</p>
                </div>
              </div>
            ) : (
              <p className="text-[12px]" style={{ color: "var(--text-dim)" }}>
                {isActive ? "Calculating..." : "Awaiting completion"}
              </p>
            )}
          </div>
        </motion.div>
      </div>

      {/* Findings Breakdown (completed only) */}
      <AnimatePresence>
        {scan?.status === "completed" && (
          <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.3 }}>
            <div className="card p-5">
              <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Findings Breakdown</h3>
              <div className="grid grid-cols-5 gap-3">
                {["critical", "high", "medium", "low", "info"].map((level) => (
                  <div key={level} className="text-center p-3 rounded-lg" style={{ background: `${SEV_COLORS[level]}08` }}>
                    <p className="text-[20px] font-bold font-mono" style={{ color: SEV_COLORS[level] }}>
                      {sev[level] || 0}
                    </p>
                    <p className="text-[10px] font-medium uppercase mt-1" style={{ color: SEV_COLORS[level] }}>{level}</p>
                  </div>
                ))}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Actions */}
      {scan?.status === "completed" && (
        <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.35 }}>
          <div className="flex items-center gap-3">
            <Link href="/dashboard/reports" className="btn btn-sm btn-primary">
              <FileText className="w-3.5 h-3.5" /> View Reports <ArrowRight className="w-3.5 h-3.5" />
            </Link>
            <a
              href={`/api/scan/${id}`}
              target="_blank"
              rel="noopener noreferrer"
              className="btn btn-sm btn-secondary"
            >
              <ExternalLink className="w-3.5 h-3.5" /> Raw JSON
            </a>
            <Link href="/dashboard/scans" className="btn btn-sm btn-secondary">
              <ArrowLeft className="w-3.5 h-3.5" /> All Scans
            </Link>
          </div>
        </motion.div>
      )}
    </div>
  );
}
