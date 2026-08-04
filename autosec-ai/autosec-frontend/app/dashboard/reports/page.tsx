'use client';

import { useEffect, useState, useCallback } from "react";
import { motion } from "framer-motion";
import Link from "next/link";
import {
  Loader2, RefreshCw, FileText, Download, ExternalLink,
  Shield, Zap, Settings, FileSpreadsheet, FileJson,
  ChevronDown,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import { DataTable, type Column } from "@/app/components/dashboard/DataTable";
import { DashboardSkeleton } from "@/app/components/dashboard/SkeletonLoader";

const EASE = [0.22, 1, 0.36, 1] as const;

function scoreOf(s: any) {
  const penalty = (s.critical || 0) * 70 + (s.high || 0) * 30 + (s.medium || 0) * 8 + (s.low || 0) * 2;
  return Math.max(0, Math.min(100, 100 - penalty));
}
function gradeOf(score: number) {
  if (score >= 90) return { letter: "A", color: "var(--success)" };
  if (score >= 75) return { letter: "B", color: "var(--primary)" };
  if (score >= 60) return { letter: "C", color: "var(--warning)" };
  if (score >= 40) return { letter: "D", color: "var(--warning)" };
  return { letter: "F", color: "var(--danger)" };
}
function total(s: any) { return (s.critical || 0) + (s.high || 0) + (s.medium || 0) + (s.low || 0) + (s.info || 0); }
function timeAgo(iso: string) {
  const m = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (m < 1) return "Just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}
function formatDate(iso: string) {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
}

/* ── EMPTY STATE ───────────────────────────────────────────────── */
function ReportsEmptyView() {
  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5, ease: EASE }}
      className="flex flex-col items-center justify-center py-20 px-4 text-center"
    >
      <div className="w-24 h-24 rounded-2xl flex items-center justify-center mb-6"
        style={{ background: "var(--bg-inset)", border: "1px solid var(--border-subtle)" }}
      >
        <div className="relative">
          <FileText className="w-12 h-12" style={{ color: "var(--text-dim)" }} />
          <Shield className="w-5 h-5 absolute -bottom-1 -right-1" style={{ color: "var(--primary)" }} />
        </div>
      </div>
      <h2 className="text-[18px] font-bold mb-2" style={{ color: "var(--text-primary)" }}>No reports yet</h2>
      <p className="text-[13px] max-w-md mb-6" style={{ color: "var(--text-muted)" }}>
        Generate downloadable reports after completing your first security scan. Reports include executive summaries, technical findings, and compliance details.
      </p>
      <div className="flex items-center gap-3">
        <Link href="/dashboard/scans/new"
          className="inline-flex items-center gap-2 text-[14px] font-semibold text-white px-6 py-3 rounded-xl transition-all duration-200"
          style={{ background: "var(--gradient-primary)", boxShadow: "var(--shadow-glow, 0 2px 16px rgba(96,165,250,0.25))" }}
          onMouseEnter={e => { e.currentTarget.style.transform = "translateY(-1px)"; e.currentTarget.style.boxShadow = "var(--shadow-lg)"; }}
          onMouseLeave={e => { e.currentTarget.style.transform = "translateY(0)"; e.currentTarget.style.boxShadow = "var(--shadow-glow)"; }}
        >
          <Zap className="w-4 h-4" /> Run First Scan
        </Link>
        <a href="#"
          onClick={e => { e.preventDefault(); }}
          className="inline-flex items-center gap-2 text-[13px] font-medium px-5 py-3 rounded-xl transition-all duration-200"
          style={{ background: "var(--bg-inset)", border: "1px solid var(--border)", color: "var(--text-secondary)" }}
          onMouseEnter={e => { e.currentTarget.style.background = "var(--bg-card-hover)"; e.currentTarget.style.borderColor = "var(--border-medium)"; }}
          onMouseLeave={e => { e.currentTarget.style.background = "var(--bg-inset)"; e.currentTarget.style.borderColor = "var(--border)"; }}
        >
          <ExternalLink className="w-4 h-4" /> Learn About Reports
        </a>
      </div>
    </motion.div>
  );
}

/* ── ACTIVE STATE ──────────────────────────────────────────────── */
function ReportsActiveView({ scans, onRefresh, loading }: { scans: any[]; onRefresh: () => void; loading: boolean }) {
  const { user } = useAuth();
  const [downloading, setDownloading] = useState<string | null>(null);
  const [formatOpen, setFormatOpen] = useState<string | null>(null);

  const downloadReport = async (scanId: string, format: "html" | "pdf" | "csv" | "json") => {
    if (!user) return;
    const key = `${scanId}-${format}`;
    setDownloading(key);
    setFormatOpen(null);
    try {
      const token = await user.getIdToken(true);
      const res = await fetch(`/api/scan/${scanId}/${format}`, { headers: { Authorization: `Bearer ${token}` }, credentials: "include" });
      if (!res.ok) { console.error("Download failed:", res.status); return; }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      if (format === "html") {
        window.open(url, "_blank");
        setTimeout(() => URL.revokeObjectURL(url), 10000);
      } else {
        const a = document.createElement("a"); a.href = url; a.download = `wardyn_report_${scanId}.${format}`; document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    } catch {}
    finally { setDownloading(null); }
  };

  const formatIcons: Record<string, React.ReactNode> = {
    html: <FileText className="w-3.5 h-3.5" />,
    pdf: <Download className="w-3.5 h-3.5" />,
    csv: <FileSpreadsheet className="w-3.5 h-3.5" />,
    json: <FileJson className="w-3.5 h-3.5" />,
  };

  const formatLabels: Record<string, string> = {
    html: "HTML",
    pdf: "PDF",
    csv: "CSV",
    json: "JSON",
  };

  const columns: Column<any>[] = [
    {
      key: "target_url", label: "Report", sortable: true, render: (s) => {
        const score = scoreOf(s.severity_summary || {});
        const grade = gradeOf(score);
        return (
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg flex items-center justify-center shrink-0 font-bold text-sm"
              style={{ background: `color-mix(in srgb, ${grade.color} 10%, transparent)`, color: grade.color, border: `1px solid color-mix(in srgb, ${grade.color} 20%, transparent)` }}
            >
              {grade.letter}
            </div>
            <div className="min-w-0">
              <p className="text-[13px] font-medium truncate" style={{ color: "var(--text-primary)" }}>{s.target_url || "Security Report"}</p>
              <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>{total(s.severity_summary || {})} findings · {timeAgo(s.scan_start)}</p>
            </div>
          </div>
        );
      }
    },
    { key: "project", label: "Project", sortable: true, render: (s) => (
      <span className="text-[12px]" style={{ color: "var(--text-secondary)" }}>{s.project_name || s.target_url?.split("/")[2] || "—"}</span>
    )},
    { key: "generated_by", label: "Generated By", render: (s) => (
      <span className="text-[12px]" style={{ color: "var(--text-secondary)" }}>{s.creator_name || s.creator_email || "—"}</span>
    )},
    { key: "created", label: "Created", sortable: true, render: (s) => (
      <span className="text-[12px]" style={{ color: "var(--text-secondary)" }}>{formatDate(s.scan_start)}</span>
    )},
    { key: "status", label: "Status", render: (s) => {
      const statusColors: Record<string, string> = {
        completed: "var(--success)",
        failed: "var(--danger)",
        scanning: "var(--info)",
        queued: "var(--text-dim)",
      };
      return (
        <span className="text-[11px] font-semibold px-2 py-0.5 rounded" style={{
          background: `color-mix(in srgb, ${statusColors[s.status] || "var(--text-dim)"} 10%, transparent)`,
          color: statusColors[s.status] || "var(--text-dim)",
        }}>
          {s.status}
        </span>
      );
    }},
    { key: "format", label: "Format", render: (s) => (
      <div className="relative">
        <button
          onClick={() => setFormatOpen(formatOpen === s.scan_id ? null : s.scan_id)}
          className="btn btn-xs btn-secondary gap-1"
        >
          <FileText className="w-3 h-3" />
          Export
          <ChevronDown className="w-3 h-3" />
        </button>
        {formatOpen === s.scan_id && (
          <>
            <div className="fixed inset-0 z-10" onClick={() => setFormatOpen(null)} />
            <div className="absolute right-0 top-full mt-1 z-20 min-w-[140px] rounded-lg overflow-hidden"
              style={{ background: "var(--bg-card)", border: "1px solid var(--border)", boxShadow: "var(--shadow-lg)" }}
            >
              {(["html", "pdf", "csv", "json"] as const).map(fmt => (
                <button
                  key={fmt}
                  onClick={() => downloadReport(s.scan_id, fmt)}
                  disabled={downloading === `${s.scan_id}-${fmt}`}
                  className="w-full flex items-center gap-2 px-3 py-2 text-[12px] transition-colors"
                  style={{ color: "var(--text-secondary)" }}
                  onMouseEnter={e => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
                  onMouseLeave={e => { e.currentTarget.style.background = "transparent"; }}
                >
                  {downloading === `${s.scan_id}-${fmt}` ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : formatIcons[fmt]}
                  <span className="font-medium">{formatLabels[fmt]}</span>
                </button>
              ))}
            </div>
          </>
        )}
      </div>
    )},
  ];

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <motion.div
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, ease: EASE }}
        >
          <h1 className="text-[20px] font-bold" style={{ color: "var(--text-primary)" }}>Reports</h1>
          <p className="text-[13px] mt-0.5" style={{ color: "var(--text-muted)" }}>
            {scans.length} completed scan{scans.length !== 1 ? "s" : ""}
          </p>
        </motion.div>
        <button onClick={onRefresh} className="btn btn-sm btn-secondary">
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
        </button>
      </div>

      <motion.div
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.1 }}
      >
        <DataTable
          columns={columns}
          data={scans}
          pageSize={10}
          searchable
          searchPlaceholder="Search reports..."
          searchKey="target_url"
          emptyMessage="No reports yet"
          emptyIcon={<FileText className="w-8 h-8" style={{ color: "var(--text-dim)", opacity: 0.4 }} />}
        />
      </motion.div>
    </div>
  );
}

/* ── MAIN PAGE ─────────────────────────────────────────────────── */
export default function ReportsPage() {
  const { user } = useAuth();
  const [scans, setScans] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchScans = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    try {
      const token = await user.getIdToken();
      const res = await fetch(`/api/scans`, { headers: { Authorization: `Bearer ${token}` }, credentials: "include" });
      if (res.ok) { const d = await res.json(); const list = Array.isArray(d) ? d : d.scans ?? []; setScans(list.filter((s: any) => s.status === "completed")); }
    } catch {}
    finally { setLoading(false); }
  }, [user]);

  useEffect(() => { fetchScans(); }, [fetchScans]);

  if (loading) return <DashboardSkeleton />;

  return scans.length === 0
    ? <ReportsEmptyView />
    : <ReportsActiveView scans={scans} onRefresh={fetchScans} loading={loading} />;
}
