"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { use } from "react";
import { AnimatePresence, motion } from "framer-motion";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Download,
  ExternalLink,
  FileJson,
  FileSpreadsheet,
  FileText,
  Globe2,
  RefreshCw,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import {
  ErrorState,
  LoadingState,
  PageHeader,
  ScoreGauge,
  SectionCard,
  SeverityBar,
  StatusPill,
  Toast,
} from "@/app/components/dashboard/ui";
import {
  SEVERITIES,
  downloadFile,
  durationLabel,
  fetchScan,
  formatDateTime,
  gradeOf,
  isActiveStatus,
  scoreOf,
  severitySummary,
  shortId,
  titleCase,
  totalFindings,
  type ScanReport,
} from "@/lib/vapt-data";

const PHASES = [
  { id: "queued", label: "Queued" },
  { id: "crawling", label: "Crawling" },
  { id: "scanning", label: "Scanning" },
  { id: "analyzing", label: "Analyzing" },
  { id: "completed", label: "Complete" },
];

export default function ScanTrackPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const { user } = useAuth();
  const [scan, setScan] = useState<ScanReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [downloading, setDownloading] = useState("");
  const [toast, setToast] = useState<{ message: string; tone: "success" | "danger" } | null>(null);

  const load = useCallback(
    async (silent = false) => {
      if (!user) return;
      if (!silent) setLoading(true);
      setError("");
      try {
        setScan(await fetchScan(user, id));
      } catch (err) {
        setError(err instanceof Error ? err.message : "Unable to load scan");
      } finally {
        setLoading(false);
      }
    },
    [user, id],
  );

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!scan || !isActiveStatus(scan.status)) return;
    const timer = setInterval(() => {
      void load(true);
    }, 4000);
    return () => clearInterval(timer);
  }, [scan, load]);

  const sev = useMemo(() => severitySummary(scan), [scan]);
  const score = useMemo(() => scoreOf(scan), [scan]);
  const grade = gradeOf(score);
  const active = scan ? isActiveStatus(scan.status) : false;
  const currentPhase = PHASES.findIndex((phase) => phase.id === scan?.status);

  const download = async (format: "pdf" | "html" | "csv" | "json") => {
    setDownloading(format);
    try {
      await downloadFile(user, `/scan/${id}/${format}`, `wardyn_${id}.${format}`);
      setToast({ message: `${format.toUpperCase()} download started`, tone: "success" });
    } catch (err) {
      setToast({ message: err instanceof Error ? err.message : "Download failed", tone: "danger" });
    } finally {
      setDownloading("");
    }
  };

  if (loading && !scan) {
    return (
      <div className="app-panel">
        <LoadingState label="Loading assessment" />
      </div>
    );
  }

  if (error && !scan) {
    return (
      <div className="app-panel">
        <ErrorState message={error} onRetry={() => void load()} />
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="app-panel">
        <ErrorState message="Scan not found" onRetry={() => void load()} />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Assessment detail"
        title="Scan report"
        description={`${scan.target_url} · ${shortId(scan.scan_id)}`}
        items={["Scans", shortId(scan.scan_id)]}
        actions={
          <>
            <Link href="/dashboard/scans" className="btn btn-secondary btn-sm">
              <ArrowLeft className="w-3.5 h-3.5" /> All scans
            </Link>
            <button
              onClick={() => void load(true)}
              className="btn btn-secondary btn-sm"
              aria-label="Refresh scan"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            </button>
          </>
        }
      />

      <section className="app-panel p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <StatusPill status={scan.status} />
              {scan.authorization_confirmed === false && (
                <span
                  className="chip"
                  style={{ background: "var(--danger-subtle)", color: "var(--danger)" }}
                >
                  Authorization not confirmed
                </span>
              )}
            </div>
            <h2
              className="mt-3 truncate text-[18px] font-semibold"
              style={{ color: "var(--text-primary)" }}
            >
              {scan.target_url}
            </h2>
            <p className="mt-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
              Started {formatDateTime(scan.scan_start)} ·{" "}
              {durationLabel(scan.scan_start, scan.scan_end)}
            </p>
          </div>
          <div className="flex items-center gap-4">
            <ScoreGauge score={score} size={92} />
            <div>
              <p className="text-[12px] font-medium" style={{ color: grade.color }}>
                {grade.label}
              </p>
              <p className="mt-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
                {totalFindings(scan)} findings
              </p>
            </div>
          </div>
        </div>

        <div className="mt-6 grid grid-cols-2 gap-2 sm:grid-cols-5">
          {PHASES.map((phase, index) => {
            const done = scan.status === "completed" || (currentPhase > index && currentPhase >= 0);
            const current = currentPhase === index;
            const failed = scan.status === "failed" && index === Math.max(0, currentPhase);
            const color = failed
              ? "var(--danger)"
              : current
                ? "var(--primary)"
                : done
                  ? "var(--success)"
                  : "var(--border-medium)";
            return (
              <div
                key={phase.id}
                className="flex items-center gap-2 rounded-lg px-2.5 py-2"
                style={{ background: current ? "var(--primary-subtle)" : "var(--bg-inset)" }}
              >
                <span
                  className="grid h-6 w-6 shrink-0 place-items-center rounded-full"
                  style={{ background: `color-mix(in srgb, ${color} 18%, transparent)` }}
                >
                  {done ? (
                    <CheckCircle2 className="w-3.5 h-3.5" style={{ color }} />
                  ) : failed ? (
                    <AlertTriangle className="w-3.5 h-3.5" style={{ color }} />
                  ) : (
                    <span className="h-1.5 w-1.5 rounded-full" style={{ background: color }} />
                  )}
                </span>
                <span
                  className="truncate text-[10px] font-medium"
                  style={{ color: current || done ? "var(--text-primary)" : "var(--text-dim)" }}
                >
                  {phase.label}
                </span>
              </div>
            );
          })}
        </div>
        {scan.status === "failed" && (
          <div
            className="mt-3 rounded-lg px-3 py-2 text-[11px]"
            style={{ background: "var(--danger-subtle)", color: "var(--danger)" }}
          >
            Assessment ended with a failed status. Check recorded errors below.
          </div>
        )}
      </section>

      <AnimatePresence>
        {active && (
          <motion.section
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: "auto" }}
            exit={{ opacity: 0, height: 0 }}
            className="app-panel flex items-center gap-4 p-5"
          >
            <span
              className="relative grid h-10 w-10 place-items-center rounded-full"
              style={{ background: "var(--primary-subtle)" }}
            >
              <Activity className="w-5 h-5" style={{ color: "var(--primary)" }} />
              <span
                className="absolute inset-0 animate-spin rounded-full border-2"
                style={{ borderColor: "var(--primary)", borderTopColor: "transparent" }}
              />
            </span>
            <div>
              <p className="text-[12px] font-semibold" style={{ color: "var(--text-primary)" }}>
                {titleCase(scan.status)}
              </p>
              <p className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                This view refreshes automatically while the assessment is active.
              </p>
            </div>
          </motion.section>
        )}
      </AnimatePresence>

      <div className="grid gap-4 lg:grid-cols-3">
        <SectionCard title="Target" subtitle="Assessment scope" bodyClassName="p-5">
          <div className="space-y-3 text-[11px]">
            <div className="flex items-start justify-between gap-4">
              <span style={{ color: "var(--text-dim)" }}>URL</span>
              <a
                href={scan.target_url}
                target="_blank"
                rel="noopener noreferrer"
                className="truncate"
                style={{ color: "var(--primary)" }}
              >
                {scan.target_url} <ExternalLink className="inline w-3 h-3" />
              </a>
            </div>
            <div className="flex justify-between gap-4">
              <span style={{ color: "var(--text-dim)" }}>Application</span>
              <span className="text-right" style={{ color: "var(--text-secondary)" }}>
                {scan.application_name || "Not recorded"}
              </span>
            </div>
            <div className="flex justify-between gap-4">
              <span style={{ color: "var(--text-dim)" }}>Assessment</span>
              <span className="text-right" style={{ color: "var(--text-secondary)" }}>
                {scan.assessment_type || "Not recorded"}
              </span>
            </div>
            <div className="flex justify-between gap-4">
              <span style={{ color: "var(--text-dim)" }}>Authorization</span>
              <span
                style={{
                  color: scan.authorization_confirmed ? "var(--success)" : "var(--text-muted)",
                }}
              >
                {scan.authorization_confirmed ? "Confirmed" : "Not recorded"}
              </span>
            </div>
          </div>
        </SectionCard>

        <SectionCard title="Timing" subtitle="Recorded run window" bodyClassName="p-5">
          <div className="space-y-3 text-[11px]">
            <div className="flex justify-between">
              <span style={{ color: "var(--text-dim)" }}>Started</span>
              <span style={{ color: "var(--text-secondary)" }}>
                {formatDateTime(scan.scan_start)}
              </span>
            </div>
            <div className="flex justify-between">
              <span style={{ color: "var(--text-dim)" }}>Ended</span>
              <span style={{ color: "var(--text-secondary)" }}>
                {scan.scan_end ? formatDateTime(scan.scan_end) : "In progress"}
              </span>
            </div>
            <div className="flex justify-between">
              <span style={{ color: "var(--text-dim)" }}>Duration</span>
              <span style={{ color: "var(--text-secondary)" }}>
                {durationLabel(scan.scan_start, scan.scan_end)}
              </span>
            </div>
            <div className="flex justify-between">
              <span style={{ color: "var(--text-dim)" }}>Scan ID</span>
              <span className="app-mono" style={{ color: "var(--text-secondary)" }}>
                {shortId(scan.scan_id)}
              </span>
            </div>
          </div>
        </SectionCard>

        <SectionCard title="Finding load" subtitle="Severity distribution" bodyClassName="p-5">
          <div className="grid grid-cols-5 gap-1.5">
            {SEVERITIES.map((key) => (
              <div
                key={key}
                className="rounded-lg px-1 py-2 text-center"
                style={{ background: "var(--bg-inset)" }}
              >
                <p
                  className="text-[15px] font-semibold"
                  style={{ color: sev[key] ? `var(--sev-${key})` : "var(--text-dim)" }}
                >
                  {sev[key]}
                </p>
                <p
                  className="mt-0.5 text-[8px] uppercase tracking-wide"
                  style={{ color: "var(--text-dim)" }}
                >
                  {key}
                </p>
              </div>
            ))}
          </div>
          <div className="mt-4">
            <SeverityBar summary={sev} />
          </div>
          {scan.status === "completed" && (
            <Link
              href={`/dashboard/findings?scan=${scan.scan_id}`}
              className="mt-4 inline-flex items-center gap-1 text-[11px] font-medium"
              style={{ color: "var(--primary)" }}
            >
              Inspect findings <ExternalLink className="w-3 h-3" />
            </Link>
          )}
        </SectionCard>
      </div>

      {scan.status === "completed" && (
        <SectionCard
          title="Outputs"
          subtitle="Download recorded report artifacts"
          bodyClassName="p-4"
          action={
            <Link href="/dashboard/reports" className="btn btn-xs btn-ghost">
              Report center
            </Link>
          }
        >
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {(
              [
                { key: "pdf", label: "Enterprise PDF", icon: FileText, hint: "Formatted report" },
                { key: "html", label: "Interactive HTML", icon: Globe2, hint: "Open in browser" },
                {
                  key: "csv",
                  label: "Findings CSV",
                  icon: FileSpreadsheet,
                  hint: "Spreadsheet export",
                },
                { key: "json", label: "Raw JSON", icon: FileJson, hint: "Complete record" },
              ] as const
            ).map((item) => (
              <button
                key={item.key}
                onClick={() => void download(item.key)}
                disabled={downloading === item.key}
                className="app-panel app-focus flex items-center gap-3 p-3 text-left"
              >
                <item.icon className="w-4 h-4 shrink-0" style={{ color: "var(--primary)" }} />
                <span className="min-w-0">
                  <span
                    className="block truncate text-[11px] font-medium"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {item.label}
                  </span>
                  <span className="block truncate text-[10px]" style={{ color: "var(--text-dim)" }}>
                    {downloading === item.key ? "Preparing…" : item.hint}
                  </span>
                </span>
                <Download
                  className="ml-auto w-3.5 h-3.5 shrink-0"
                  style={{ color: "var(--text-dim)" }}
                />
              </button>
            ))}
          </div>
        </SectionCard>
      )}

      {scan.ai_analysis && (
        <SectionCard
          title="AI analysis"
          subtitle="Grounded in this assessment only"
          bodyClassName="p-5"
          action={
            <Link href="/dashboard/ai" className="btn btn-xs btn-ghost">
              Open
            </Link>
          }
        >
          <p className="text-[12px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            {scan.ai_analysis.summary || "No summary recorded."}
          </p>
          {scan.ai_analysis.prioritized_vulns?.length > 0 && (
            <div className="mt-4 flex flex-wrap gap-2">
              {scan.ai_analysis.prioritized_vulns.slice(0, 5).map((item, index) => (
                <span
                  key={`${item}-${index}`}
                  className="chip"
                  style={{ background: "var(--bg-inset)", color: "var(--text-muted)" }}
                >
                  {item}
                </span>
              ))}
            </div>
          )}
        </SectionCard>
      )}

      {scan.errors?.length > 0 && (
        <SectionCard
          title="Assessment errors"
          subtitle="Recorded by the backend"
          bodyClassName="p-5"
        >
          <ul className="space-y-2">
            {scan.errors.map((message, index) => (
              <li
                key={`${message}-${index}`}
                className="rounded-lg px-3 py-2 text-[11px]"
                style={{ background: "var(--danger-subtle)", color: "var(--danger)" }}
              >
                {message}
              </li>
            ))}
          </ul>
        </SectionCard>
      )}

      {toast && <Toast message={toast.message} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
