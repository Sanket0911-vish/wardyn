"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import Link from "next/link";
import {
  CheckCircle2,
  Download,
  FileJson,
  FileSpreadsheet,
  FileText,
  Loader2,
  Plus,
  RefreshCw,
  Settings2,
  ShieldCheck,
  X,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import {
  EmptyPanel,
  ErrorState,
  InlineNotice,
  LoadingState,
  PageHeader,
  SectionCard,
  SeverityBar,
  StatusPill,
  Toast,
} from "@/app/components/dashboard/ui";
import {
  apiRequest,
  downloadFile,
  fetchScans,
  formatDateTime,
  gradeOf,
  hostOf,
  scoreOf,
  severitySummary,
  shortId,
  type ScanReport,
} from "@/lib/vapt-data";

type ReportType = "full" | "executive" | "remediation" | "complete";
type ReviewStatus = "pending" | "approved" | "edited" | "rejected";

type ReportOptions = {
  report_type: ReportType;
  title: string;
  client_name: string;
  application_name: string;
  assessment_period: string;
  version: string;
  prepared_by: string;
  reviewed_by: string;
  approved_by: string;
  include_evidence: boolean;
  include_retest: boolean;
  include_ai_analysis: boolean;
  ai_review_status: ReviewStatus;
  finding_ids: string[];
  template: "enterprise" | "classic";
  logo_data_url: string;
};

type Snapshot = {
  report_id: string;
  scan_id: string;
  version: string;
  report_type: string;
  generated_at: string;
  finding_count: number;
  download_url: string;
};

const defaultOptions = (scan?: ScanReport): ReportOptions => ({
  report_type: "full",
  title: scan ? `${hostOf(scan.target_url)} Security Assessment` : "",
  client_name: scan?.client_name ?? "",
  application_name: scan?.application_name ?? "",
  assessment_period: scan?.assessment_period ?? "",
  version: "1.0",
  prepared_by: scan?.prepared_by || "Wardyn",
  reviewed_by: scan?.reviewed_by ?? "",
  approved_by: scan?.approved_by ?? "",
  include_evidence: true,
  include_retest: true,
  include_ai_analysis: true,
  ai_review_status: "pending",
  finding_ids: [],
  template: "enterprise",
  logo_data_url: "",
});

const REPORT_TYPES: { value: ReportType; label: string; copy: string }[] = [
  { value: "full", label: "Full assessment", copy: "Complete technical and executive report" },
  { value: "executive", label: "Executive", copy: "Leadership-focused risk summary" },
  { value: "remediation", label: "Remediation", copy: "Owner and prioritization view" },
  { value: "complete", label: "Complete", copy: "All enabled assessment sections" },
];

function labelStyle(): React.CSSProperties {
  return {
    display: "block",
    fontSize: 10,
    fontWeight: 600,
    letterSpacing: "0.06em",
    textTransform: "uppercase",
    color: "var(--text-dim)",
    marginBottom: 6,
  };
}

function inputStyle(): React.CSSProperties {
  return {
    width: "100%",
    background: "var(--bg-inset)",
    border: "1px solid var(--border)",
    borderRadius: 9,
    color: "var(--text-primary)",
    fontSize: 16,
    padding: "9px 11px",
    outline: "none",
  };
}

function Field({
  label,
  children,
  span = false,
}: {
  label: string;
  children: React.ReactNode;
  span?: boolean;
}) {
  return (
    <label className={span ? "sm:col-span-2" : ""}>
      <span style={labelStyle()}>{label}</span>
      {children}
    </label>
  );
}

export default function ReportsPage() {
  const { user } = useAuth();
  const [scans, setScans] = useState<ScanReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [configScan, setConfigScan] = useState<ScanReport | null>(null);
  const [options, setOptions] = useState<ReportOptions>(defaultOptions());
  const [logoName, setLogoName] = useState("");
  const [generating, setGenerating] = useState(false);
  const [generationError, setGenerationError] = useState("");
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [downloading, setDownloading] = useState("");
  const [toast, setToast] = useState<{ message: string; tone: "success" | "danger" } | null>(null);

  const load = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError("");
    try {
      setScans(await fetchScans(user));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load reports");
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void load();
  }, [load]);

  const completed = useMemo(() => scans.filter((scan) => scan.status === "completed"), [scans]);

  const openBuilder = (scan: ScanReport) => {
    setConfigScan(scan);
    setOptions(defaultOptions(scan));
    setLogoName("");
    setGenerationError("");
  };

  const setField = <K extends keyof ReportOptions>(key: K, value: ReportOptions[K]) => {
    setOptions((current) => ({ ...current, [key]: value }));
  };

  const onLogoChange = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!["image/png", "image/jpeg"].includes(file.type)) {
      setGenerationError("Logo must be a PNG or JPEG image.");
      return;
    }
    if (file.size > 2_000_000) {
      setGenerationError("Logo must be smaller than 2 MB.");
      return;
    }
    setGenerationError("");
    setLogoName(file.name);
    const reader = new FileReader();
    reader.onload = () => setField("logo_data_url", String(reader.result ?? ""));
    reader.readAsDataURL(file);
  };

  const generate = async () => {
    if (!configScan || !user) return;
    setGenerating(true);
    setGenerationError("");
    try {
      const snapshot = await apiRequest<Snapshot>(user, `/scan/${configScan.scan_id}/report`, {
        method: "POST",
        body: JSON.stringify(options),
      });
      setSnapshots((current) => [
        snapshot,
        ...current.filter((item) => item.report_id !== snapshot.report_id),
      ]);
      setToast({ message: "Enterprise report generated", tone: "success" });
      setConfigScan(null);
    } catch (err) {
      setGenerationError(err instanceof Error ? err.message : "Report generation failed");
    } finally {
      setGenerating(false);
    }
  };

  const download = async (scanId: string, format: "pdf" | "html" | "csv" | "json") => {
    setDownloading(`${scanId}-${format}`);
    try {
      await downloadFile(user, `/scan/${scanId}/${format}`, `wardyn_${scanId}.${format}`);
      setToast({ message: `${format.toUpperCase()} download started`, tone: "success" });
    } catch (err) {
      setToast({ message: err instanceof Error ? err.message : "Download failed", tone: "danger" });
    } finally {
      setDownloading("");
    }
  };

  const downloadSnapshot = async (snapshot: Snapshot) => {
    setDownloading(snapshot.report_id);
    try {
      await downloadFile(user, snapshot.download_url, `wardyn_report_${snapshot.report_id}.pdf`);
      setToast({ message: "Snapshot download started", tone: "success" });
    } catch (err) {
      setToast({ message: err instanceof Error ? err.message : "Download failed", tone: "danger" });
    } finally {
      setDownloading("");
    }
  };

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Deliverables"
        title="Reports"
        description="Generate enterprise PDF snapshots and export recorded assessment artifacts."
        actions={
          <>
            <button
              onClick={() => void load()}
              className="btn btn-secondary btn-sm"
              aria-label="Refresh reports"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            </button>
            <Link href="/dashboard/scans/new" className="btn btn-primary btn-sm">
              <Plus className="w-3.5 h-3.5" /> New scan
            </Link>
          </>
        }
      />

      <InlineNotice tone="info" title="Snapshot visibility">
        Reports generated in this session are listed below. The backend does not expose a
        report-list endpoint, so older snapshots are not invented here.
      </InlineNotice>

      {loading ? (
        <SectionCard
          title="Loading reports"
          subtitle="Fetching completed assessment records"
          bodyClassName="p-0"
        >
          <LoadingState label="Loading report sources" />
        </SectionCard>
      ) : error ? (
        <SectionCard
          title="Unable to load reports"
          subtitle="Report sources could not be retrieved"
          bodyClassName="p-0"
        >
          <ErrorState message={error} onRetry={() => void load()} />
        </SectionCard>
      ) : completed.length === 0 ? (
        <SectionCard
          title="Report sources"
          subtitle="No completed assessments available"
          bodyClassName="p-0"
        >
          <EmptyPanel
            icon={FileText}
            title="No completed assessments to report"
            description="Reports can only be generated from completed scans. Start an authorized assessment to create a real report source."
            actionLabel="Start a scan"
            actionHref="/dashboard/scans/new"
          />
        </SectionCard>
      ) : (
        <>
          {snapshots.length > 0 && (
            <SectionCard
              title="Generated this session"
              subtitle="Immutable PDF snapshots"
              bodyClassName="p-4"
            >
              <div className="space-y-2">
                {snapshots.map((snapshot) => (
                  <div
                    key={snapshot.report_id}
                    className="app-panel flex flex-wrap items-center gap-3 p-3"
                  >
                    <span
                      className="grid h-9 w-9 place-items-center rounded-lg"
                      style={{ background: "var(--success-subtle)" }}
                    >
                      <CheckCircle2 className="w-4 h-4" style={{ color: "var(--success)" }} />
                    </span>
                    <div className="min-w-0 flex-1">
                      <p
                        className="truncate text-[12px] font-medium"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {snapshot.report_id}
                      </p>
                      <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                        {snapshot.report_type} · v{snapshot.version} · {snapshot.finding_count}{" "}
                        findings · {formatDateTime(snapshot.generated_at)}
                      </p>
                    </div>
                    <button
                      onClick={() => void downloadSnapshot(snapshot)}
                      disabled={downloading === snapshot.report_id}
                      className="btn btn-secondary btn-xs"
                    >
                      {downloading === snapshot.report_id ? (
                        <Loader2 className="w-3 h-3 animate-spin" />
                      ) : (
                        <Download className="w-3 h-3" />
                      )}
                      Download
                    </button>
                  </div>
                ))}
              </div>
            </SectionCard>
          )}

          <SectionCard title="Report sources" subtitle="Completed assessments" bodyClassName="p-0">
            <div className="overflow-x-auto">
              <table className="w-full app-table">
                <thead>
                  <tr>
                    <th>Assessment</th>
                    <th>Posture</th>
                    <th>Findings</th>
                    <th>Status</th>
                    <th>Generated</th>
                  </tr>
                </thead>
                <tbody>
                  {completed.map((scan) => {
                    const score = scoreOf(scan);
                    return (
                      <tr key={scan.scan_id}>
                        <td>
                          <div className="flex items-center gap-3">
                            <span
                              className="grid h-8 w-8 shrink-0 place-items-center rounded-lg"
                              style={{ background: "var(--primary-subtle)" }}
                            >
                              <ShieldCheck
                                className="w-4 h-4"
                                style={{ color: "var(--primary)" }}
                              />
                            </span>
                            <div className="min-w-0">
                              <p
                                className="truncate text-[12px] font-medium"
                                style={{ color: "var(--text-primary)" }}
                              >
                                {hostOf(scan.target_url)}
                              </p>
                              <p
                                className="app-mono text-[10px]"
                                style={{ color: "var(--text-dim)" }}
                              >
                                {shortId(scan.scan_id)}
                              </p>
                            </div>
                          </div>
                        </td>
                        <td>
                          <span
                            className="text-[13px] font-semibold"
                            style={{ color: gradeOf(score).color }}
                          >
                            {score}
                          </span>
                        </td>
                        <td>
                          <div className="w-36">
                            <SeverityBar summary={severitySummary(scan)} compact />
                          </div>
                        </td>
                        <td>
                          <StatusPill status={scan.status} />
                        </td>
                        <td>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <button
                              onClick={() => openBuilder(scan)}
                              className="btn btn-xs btn-primary"
                            >
                              <Settings2 className="w-3 h-3" /> Configure
                            </button>
                            {(["pdf", "html", "csv", "json"] as const).map((format) => (
                              <button
                                key={format}
                                onClick={() => void download(scan.scan_id, format)}
                                disabled={downloading === `${scan.scan_id}-${format}`}
                                className="btn btn-xs btn-ghost uppercase"
                                title={`Download ${format.toUpperCase()}`}
                              >
                                {downloading === `${scan.scan_id}-${format}` ? (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                ) : format === "csv" ? (
                                  <FileSpreadsheet className="w-3 h-3" />
                                ) : format === "json" ? (
                                  <FileJson className="w-3 h-3" />
                                ) : (
                                  <FileText className="w-3 h-3" />
                                )}
                                {format}
                              </button>
                            ))}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </SectionCard>
        </>
      )}

      <AnimatePresence>
        {configScan && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[80] flex items-start justify-center overflow-y-auto px-4 py-8"
            style={{ background: "var(--bg-overlay)", backdropFilter: "blur(3px)" }}
            onClick={() => !generating && setConfigScan(null)}
          >
            <motion.div
              role="dialog"
              aria-modal="true"
              aria-label="Enterprise report builder"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: 10 }}
              className="w-full max-w-3xl overflow-hidden rounded-2xl"
              style={{
                background: "var(--bg-elevated)",
                border: "1px solid var(--border-medium)",
                boxShadow: "var(--shadow-xl)",
              }}
              onClick={(event) => event.stopPropagation()}
            >
              <div
                className="flex items-start justify-between gap-4 px-6 py-5"
                style={{ borderBottom: "1px solid var(--border)" }}
              >
                <div>
                  <p className="app-kicker">Enterprise report builder</p>
                  <h2
                    className="mt-1 text-[17px] font-semibold"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {hostOf(configScan.target_url)}
                  </h2>
                  <p className="mt-0.5 text-[11px]" style={{ color: "var(--text-dim)" }}>
                    {shortId(configScan.scan_id)} · {configScan.vulnerabilities?.length ?? 0}{" "}
                    recorded findings
                  </p>
                </div>
                <button
                  onClick={() => setConfigScan(null)}
                  disabled={generating}
                  className="rounded-lg p-1.5"
                  style={{ color: "var(--text-dim)" }}
                  aria-label="Close"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="app-scroll max-h-[65vh] space-y-5 overflow-y-auto px-6 py-5">
                {generationError && (
                  <InlineNotice tone="danger" title="Report generation failed">
                    {generationError}
                  </InlineNotice>
                )}

                <div>
                  <p style={labelStyle()}>Report type</p>
                  <div className="grid gap-2 sm:grid-cols-2">
                    {REPORT_TYPES.map((type) => (
                      <button
                        key={type.value}
                        onClick={() => setField("report_type", type.value)}
                        className="app-panel p-3 text-left"
                        style={{
                          borderColor:
                            options.report_type === type.value ? "var(--primary)" : "var(--border)",
                          background:
                            options.report_type === type.value
                              ? "var(--primary-subtle)"
                              : "var(--bg-card)",
                        }}
                      >
                        <p
                          className="text-[12px] font-medium"
                          style={{
                            color:
                              options.report_type === type.value
                                ? "var(--primary)"
                                : "var(--text-primary)",
                          }}
                        >
                          {type.label}
                        </p>
                        <p className="mt-0.5 text-[10px]" style={{ color: "var(--text-dim)" }}>
                          {type.copy}
                        </p>
                      </button>
                    ))}
                  </div>
                </div>

                <div className="grid gap-4 sm:grid-cols-2">
                  <Field label="Report title" span>
                    <input
                      className="input"
                      value={options.title}
                      onChange={(e) => setField("title", e.target.value)}
                      style={inputStyle()}
                    />
                  </Field>
                  <Field label="Client name">
                    <input
                      className="input"
                      value={options.client_name}
                      onChange={(e) => setField("client_name", e.target.value)}
                      style={inputStyle()}
                    />
                  </Field>
                  <Field label="Application name">
                    <input
                      className="input"
                      value={options.application_name}
                      onChange={(e) => setField("application_name", e.target.value)}
                      style={inputStyle()}
                    />
                  </Field>
                  <Field label="Assessment period">
                    <input
                      className="input"
                      value={options.assessment_period}
                      onChange={(e) => setField("assessment_period", e.target.value)}
                      placeholder="e.g. Nov 2026"
                      style={inputStyle()}
                    />
                  </Field>
                  <Field label="Version">
                    <input
                      className="input"
                      value={options.version}
                      onChange={(e) => setField("version", e.target.value)}
                      style={inputStyle()}
                    />
                  </Field>
                  <Field label="Prepared by">
                    <input
                      className="input"
                      value={options.prepared_by}
                      onChange={(e) => setField("prepared_by", e.target.value)}
                      style={inputStyle()}
                    />
                  </Field>
                  <Field label="Reviewed by">
                    <input
                      className="input"
                      value={options.reviewed_by}
                      onChange={(e) => setField("reviewed_by", e.target.value)}
                      style={inputStyle()}
                    />
                  </Field>
                  <Field label="Approved by">
                    <input
                      className="input"
                      value={options.approved_by}
                      onChange={(e) => setField("approved_by", e.target.value)}
                      style={inputStyle()}
                    />
                  </Field>
                  <Field label="AI review status">
                    <select
                      className="input"
                      value={options.ai_review_status}
                      onChange={(e) => setField("ai_review_status", e.target.value as ReviewStatus)}
                      style={inputStyle()}
                    >
                      <option value="pending">Pending</option>
                      <option value="approved">Approved</option>
                      <option value="edited">Edited</option>
                      <option value="rejected">Rejected</option>
                    </select>
                  </Field>
                  <Field label="Template">
                    <select
                      className="input"
                      value={options.template}
                      onChange={(e) =>
                        setField("template", e.target.value as "enterprise" | "classic")
                      }
                      style={inputStyle()}
                    >
                      <option value="enterprise">Enterprise</option>
                      <option value="classic">Classic</option>
                    </select>
                  </Field>
                  <Field label="Finding IDs (comma separated)" span>
                    <input
                      className="input"
                      value={options.finding_ids.join(", ")}
                      onChange={(e) =>
                        setField(
                          "finding_ids",
                          e.target.value
                            .split(",")
                            .map((id) => id.trim())
                            .filter(Boolean),
                        )
                      }
                      placeholder="Leave blank to include all findings"
                      style={inputStyle()}
                    />
                  </Field>
                </div>

                <div className="app-panel p-4">
                  <p className="text-[12px] font-semibold" style={{ color: "var(--text-primary)" }}>
                    Included sections
                  </p>
                  <div className="mt-3 grid gap-2 sm:grid-cols-3">
                    {(
                      [
                        ["include_evidence", "Evidence appendix"],
                        ["include_retest", "Retest section"],
                        ["include_ai_analysis", "AI analysis"],
                      ] as const
                    ).map(([key, label]) => (
                      <label
                        key={key}
                        className="flex items-center gap-2 text-[11px]"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        <input
                          type="checkbox"
                          checked={options[key]}
                          onChange={(e) => setField(key, e.target.checked)}
                        />
                        {label}
                      </label>
                    ))}
                  </div>
                </div>

                <div className="app-panel p-4">
                  <p style={labelStyle()}>Client logo (PNG or JPEG, max 2 MB)</p>
                  <input
                    type="file"
                    accept="image/png,image/jpeg"
                    onChange={onLogoChange}
                    className="text-[11px]"
                    style={{ color: "var(--text-muted)" }}
                  />
                  {logoName && (
                    <p className="mt-1 text-[10px]" style={{ color: "var(--success)" }}>
                      {logoName}
                    </p>
                  )}
                </div>
              </div>

              <div
                className="flex items-center justify-end gap-2 px-6 py-4"
                style={{ borderTop: "1px solid var(--border)" }}
              >
                <button
                  onClick={() => setConfigScan(null)}
                  disabled={generating}
                  className="btn btn-secondary btn-sm"
                >
                  Cancel
                </button>
                <button
                  onClick={() => void generate()}
                  disabled={generating}
                  className="btn btn-primary btn-sm"
                >
                  {generating ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <FileText className="w-3.5 h-3.5" />
                  )}
                  {generating ? "Generating…" : "Generate PDF"}
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {toast && <Toast message={toast.message} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
