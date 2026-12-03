"use client";

import { use, useCallback, useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import Link from "next/link";
import { Download, ExternalLink, Layers3, Search, ShieldCheck, X } from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import {
  EmptyPanel,
  ErrorState,
  InlineNotice,
  LoadingState,
  PageHeader,
  SectionCard,
  SeverityPill,
} from "@/app/components/dashboard/ui";
import {
  fetchScan,
  fetchScans,
  flattenFindings,
  formatDateTime,
  hostOf,
  severityColor,
  titleCase,
  type FlatFinding,
  type ScanReport,
} from "@/lib/vapt-data";

const SEVERITY_FILTERS = [
  { label: "All", value: "all" },
  { label: "Critical", value: "critical" },
  { label: "High", value: "high" },
  { label: "Medium", value: "medium" },
  { label: "Low", value: "low" },
  { label: "Info", value: "info" },
];

function exportCsv(findings: FlatFinding[]) {
  const headers = [
    "scan_id",
    "target",
    "severity",
    "name",
    "category",
    "url",
    "parameter",
    "cvss",
    "owasp",
    "cwe",
    "remediation_status",
    "validation_status",
    "scanner",
  ];
  const escape = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
  const rows = findings.map((finding) =>
    [
      finding.scan_id,
      finding.target_url,
      finding.severity,
      finding.name,
      finding.category,
      finding.url,
      finding.parameter,
      finding.cvss_score,
      finding.owasp_category,
      finding.cwe_id,
      finding.remediation_status,
      finding.validation_status,
      finding.scanner,
    ]
      .map(escape)
      .join(","),
  );
  const blob = new Blob([[headers.join(","), ...rows].join("\n")], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "wardyn_findings.csv";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function FindingsPage({
  searchParams,
}: {
  searchParams: Promise<{ scan?: string }>;
}) {
  const params = use(searchParams);
  const { user } = useAuth();
  const [scans, setScans] = useState<ScanReport[]>([]);
  const [details, setDetails] = useState<ScanReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [severity, setSeverity] = useState("all");
  const [status, setStatus] = useState("all");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<FlatFinding | null>(null);

  const load = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError("");
    try {
      const list = await fetchScans(user);
      setScans(list);
      const completed = params.scan
        ? list.filter((scan) => scan.scan_id === params.scan)
        : list.filter((scan) => scan.status === "completed");
      const detailed = await Promise.all(
        completed.slice(0, 50).map((scan) => fetchScan(user, scan.scan_id).catch(() => scan)),
      );
      setDetails(detailed);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load findings");
    } finally {
      setLoading(false);
    }
  }, [user, params.scan]);

  useEffect(() => {
    void load();
  }, [load]);

  const findings = useMemo(() => flattenFindings(details), [details]);

  const statuses = useMemo(
    () =>
      Array.from(new Set(findings.map((finding) => finding.remediation_status || "open"))).sort(),
    [findings],
  );

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return findings.filter((finding) => {
      if (severity !== "all" && finding.severity?.toLowerCase() !== severity) return false;
      if (status !== "all" && (finding.remediation_status || "open") !== status) return false;
      if (!needle) return true;
      return [
        finding.name,
        finding.category,
        finding.url,
        finding.parameter,
        finding.target_url,
        finding.cwe_id,
        finding.owasp_category,
      ].some((value) =>
        String(value ?? "")
          .toLowerCase()
          .includes(needle),
      );
    });
  }, [findings, severity, status, query]);

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Vulnerability explorer"
        title="Findings"
        description="Every finding shown here comes from a completed assessment record. No sample vulnerabilities are generated."
        items={params.scan ? ["Scans", params.scan.slice(0, 8)] : ["Findings"]}
        actions={
          <>
            <button
              onClick={() => exportCsv(filtered)}
              disabled={!filtered.length}
              className="btn btn-secondary btn-sm"
            >
              <Download className="w-3.5 h-3.5" /> Export CSV
            </button>
            <Link href="/dashboard/evidence" className="btn btn-primary btn-sm">
              <Layers3 className="w-3.5 h-3.5" /> Evidence
            </Link>
          </>
        }
      />

      {params.scan && (
        <InlineNotice tone="info" title="Filtered to a single assessment">
          Only findings from scan <span className="app-mono">{params.scan.slice(0, 8)}</span> are
          loaded.{" "}
          <Link href="/dashboard/findings" className="underline">
            Clear filter
          </Link>
        </InlineNotice>
      )}

      {loading ? (
        <SectionCard
          title="Loading findings"
          subtitle="Fetching completed assessment records"
          bodyClassName="p-0"
        >
          <LoadingState label="Loading findings" />
        </SectionCard>
      ) : error ? (
        <SectionCard
          title="Unable to load findings"
          subtitle="Finding records could not be retrieved"
          bodyClassName="p-0"
        >
          <ErrorState message={error} onRetry={() => void load()} />
        </SectionCard>
      ) : scans.length === 0 || details.length === 0 ? (
        <SectionCard
          title="Finding register"
          subtitle="No assessment data available"
          bodyClassName="p-0"
        >
          <EmptyPanel
            icon={ShieldCheck}
            title="No findings available"
            description="Findings appear after a completed scan returns vulnerability data. Start an assessment to create real results."
            actionLabel="Start a scan"
            actionHref="/dashboard/scans/new"
          />
        </SectionCard>
      ) : findings.length === 0 ? (
        <SectionCard
          title="Finding register"
          subtitle="No vulnerabilities recorded"
          bodyClassName="p-0"
        >
          <EmptyPanel
            icon={ShieldCheck}
            title="No vulnerabilities recorded"
            description="The loaded assessments completed without recorded findings."
            actionLabel="View scans"
            actionHref="/dashboard/scans"
          />
        </SectionCard>
      ) : (
        <>
          <SectionCard
            title="Filters"
            subtitle={`${filtered.length} of ${findings.length} findings`}
            bodyClassName="p-4"
          >
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex flex-wrap gap-1.5">
                {SEVERITY_FILTERS.map((item) => (
                  <button
                    key={item.value}
                    onClick={() => setSeverity(item.value)}
                    className="chip"
                    style={{
                      background: severity === item.value ? "var(--primary-subtle)" : "transparent",
                      color: severity === item.value ? "var(--primary)" : "var(--text-muted)",
                      border: `1px solid ${severity === item.value ? "var(--primary-glow)" : "var(--border)"}`,
                    }}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
              <div className="hidden h-5 w-px sm:block" style={{ background: "var(--border)" }} />
              <select
                value={status}
                onChange={(event) => setStatus(event.target.value)}
                className="input w-auto py-1.5 text-base"
                style={{ background: "var(--bg-inset)" }}
              >
                <option value="all">All remediation states</option>
                {statuses.map((item) => (
                  <option key={item} value={item}>
                    {titleCase(item)}
                  </option>
                ))}
              </select>
              <label className="relative ml-auto min-w-[220px] flex-1 sm:max-w-xs">
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 w-3.5 h-3.5 -translate-y-1/2"
                  style={{ color: "var(--text-dim)" }}
                />
                <input
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Search findings, URLs, CWE…"
                  className="input py-1.5 pl-9 text-base"
                  style={{ background: "var(--bg-inset)" }}
                />
              </label>
            </div>
          </SectionCard>

          <SectionCard
            title="Finding register"
            subtitle="Select a finding for full record details"
            bodyClassName="p-0"
          >
            <div className="overflow-x-auto">
              <table className="w-full app-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Target</th>
                    <th>CVSS</th>
                    <th>Status</th>
                    <th>Detected</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((finding, index) => (
                    <tr key={`${finding.scan_id}-${finding.vuln_id}-${index}`}>
                      <td>
                        <SeverityPill severity={finding.severity} />
                      </td>
                      <td>
                        <p
                          className="max-w-[300px] truncate text-[12px] font-medium"
                          style={{ color: "var(--text-primary)" }}
                        >
                          {finding.name}
                        </p>
                        <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                          {finding.category} · {finding.scanner || "unattributed"}
                        </p>
                      </td>
                      <td>
                        <p
                          className="max-w-[220px] truncate text-[11px]"
                          style={{ color: "var(--text-secondary)" }}
                        >
                          {hostOf(finding.url || finding.target_url)}
                        </p>
                        <p className="app-mono text-[9px]" style={{ color: "var(--text-dim)" }}>
                          {finding.scan_id.slice(0, 8)}
                        </p>
                      </td>
                      <td>
                        <span
                          className="text-[12px] font-semibold"
                          style={{ color: severityColor(finding.severity) }}
                        >
                          {finding.cvss_score || "—"}
                        </span>
                      </td>
                      <td>
                        <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {titleCase(finding.remediation_status || "open")}
                        </span>
                      </td>
                      <td>
                        <span className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                          {formatDateTime(finding.first_detected || finding.scan_start).replace(
                            ", 20",
                            ",",
                          )}
                        </span>
                      </td>
                      <td>
                        <button
                          onClick={() => setSelected(finding)}
                          className="btn btn-xs btn-ghost"
                        >
                          Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>
        </>
      )}

      <AnimatePresence>
        {selected && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[80] flex justify-end"
            style={{ background: "var(--bg-overlay)" }}
            onClick={() => setSelected(null)}
          >
            <motion.aside
              role="dialog"
              aria-modal="true"
              aria-label="Finding details"
              initial={{ x: 32, opacity: 0 }}
              animate={{ x: 0, opacity: 1 }}
              exit={{ x: 32, opacity: 0 }}
              className="app-scroll h-full w-full max-w-xl overflow-y-auto p-6"
              style={{
                background: "var(--bg-elevated)",
                borderLeft: "1px solid var(--border-medium)",
              }}
              onClick={(event) => event.stopPropagation()}
            >
              <div className="flex items-start justify-between gap-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityPill severity={selected.severity} />
                    <span
                      className="chip"
                      style={{ background: "var(--bg-inset)", color: "var(--text-muted)" }}
                    >
                      {selected.confidence || "unknown"} confidence
                    </span>
                  </div>
                  <h2
                    className="mt-3 text-[18px] font-semibold"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {selected.name}
                  </h2>
                  <p className="mt-1 text-[11px]" style={{ color: "var(--text-dim)" }}>
                    {selected.vuln_id} · {selected.scan_id.slice(0, 8)}
                  </p>
                </div>
                <button
                  onClick={() => setSelected(null)}
                  className="rounded-lg p-1.5"
                  style={{ color: "var(--text-dim)" }}
                  aria-label="Close"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="mt-6 grid gap-3 sm:grid-cols-2">
                {[
                  ["Category", selected.category],
                  ["Scanner", selected.scanner],
                  ["CVSS", selected.cvss_score || "—"],
                  ["CWE", selected.cwe_id || "Not recorded"],
                  ["OWASP", selected.owasp_category || "Not recorded"],
                  ["Validation", titleCase(selected.validation_status || "not recorded")],
                  ["Remediation", titleCase(selected.remediation_status || "open")],
                  ["Owner", selected.assigned_owner || "Not assigned"],
                  ["Target date", selected.target_date || "Not set"],
                  ["Ticket", selected.ticket_reference || "Not linked"],
                ].map(([label, value]) => (
                  <div key={label} className="app-panel p-3">
                    <p className="app-kicker">{label}</p>
                    <p
                      className="mt-1 truncate text-[12px]"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {value}
                    </p>
                  </div>
                ))}
              </div>

              <div className="mt-6 space-y-5">
                <div>
                  <p
                    style={{
                      color: "var(--text-dim)",
                      fontSize: 10,
                      fontWeight: 600,
                      letterSpacing: "0.12em",
                      textTransform: "uppercase",
                    }}
                  >
                    Affected location
                  </p>
                  <p
                    className="mt-2 break-all rounded-lg p-3 text-[11px]"
                    style={{ background: "var(--bg-inset)", color: "var(--primary)" }}
                  >
                    {selected.method} {selected.url}{" "}
                    {selected.parameter ? `· parameter: ${selected.parameter}` : ""}
                  </p>
                </div>
                {selected.description && (
                  <div>
                    <p
                      style={{
                        color: "var(--text-dim)",
                        fontSize: 10,
                        fontWeight: 600,
                        letterSpacing: "0.12em",
                        textTransform: "uppercase",
                      }}
                    >
                      Description
                    </p>
                    <p
                      className="mt-2 text-[12px] leading-relaxed"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {selected.description}
                    </p>
                  </div>
                )}
                {selected.impact && (
                  <div>
                    <p
                      style={{
                        color: "var(--text-dim)",
                        fontSize: 10,
                        fontWeight: 600,
                        letterSpacing: "0.12em",
                        textTransform: "uppercase",
                      }}
                    >
                      Impact
                    </p>
                    <p
                      className="mt-2 text-[12px] leading-relaxed"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {selected.impact}
                    </p>
                  </div>
                )}
                {selected.recommendation && (
                  <div>
                    <p
                      style={{
                        color: "var(--text-dim)",
                        fontSize: 10,
                        fontWeight: 600,
                        letterSpacing: "0.12em",
                        textTransform: "uppercase",
                      }}
                    >
                      Recommendation
                    </p>
                    <p
                      className="mt-2 text-[12px] leading-relaxed"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {selected.recommendation}
                    </p>
                  </div>
                )}
                {(selected.evidence || selected.raw_response_snippet) && (
                  <div>
                    <p
                      style={{
                        color: "var(--text-dim)",
                        fontSize: 10,
                        fontWeight: 600,
                        letterSpacing: "0.12em",
                        textTransform: "uppercase",
                      }}
                    >
                      Recorded evidence
                    </p>
                    <pre
                      className="app-scroll mt-2 overflow-x-auto rounded-lg p-3 text-[10px] leading-relaxed"
                      style={{ background: "var(--bg-inset)", color: "var(--text-secondary)" }}
                    >
                      {selected.evidence || selected.raw_response_snippet}
                    </pre>
                  </div>
                )}
                <Link
                  href={`/dashboard/scans/${selected.scan_id}`}
                  className="btn btn-secondary btn-sm"
                >
                  Open assessment <ExternalLink className="w-3 h-3" />
                </Link>
              </div>
            </motion.aside>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
