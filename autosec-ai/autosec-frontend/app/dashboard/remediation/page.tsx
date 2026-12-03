"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Download, Search, ShieldCheck } from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import {
  EmptyPanel,
  ErrorState,
  InlineNotice,
  LoadingState,
  PageHeader,
  SectionCard,
  SeverityPill,
  StatusPill,
} from "@/app/components/dashboard/ui";
import {
  fetchScan,
  fetchScans,
  flattenFindings,
  flattenRetests,
  formatDate,
  hostOf,
  shortId,
  titleCase,
  type FlatFinding,
  type FlatRetest,
  type ScanReport,
} from "@/lib/vapt-data";

function exportCsv(findings: FlatFinding[]) {
  const headers = [
    "scan_id",
    "target",
    "severity",
    "finding",
    "cvss",
    "owner",
    "remediation_status",
    "target_date",
    "ticket_reference",
  ];
  const escape = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
  const rows = findings.map((finding) =>
    [
      finding.scan_id,
      finding.target_url,
      finding.severity,
      finding.name,
      finding.cvss_score,
      finding.assigned_owner,
      finding.remediation_status,
      finding.target_date,
      finding.ticket_reference,
    ]
      .map(escape)
      .join(","),
  );
  const blob = new Blob([[headers.join(","), ...rows].join("\n")], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "wardyn_remediation_queue.csv";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function RemediationPage() {
  const { user } = useAuth();
  const [details, setDetails] = useState<ScanReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [severity, setSeverity] = useState("all");
  const [query, setQuery] = useState("");

  const load = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError("");
    try {
      const scans = await fetchScans(user);
      const completed = scans.filter((scan) => scan.status === "completed").slice(0, 50);
      setDetails(
        await Promise.all(completed.map((scan) => fetchScan(user, scan.scan_id).catch(() => scan))),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load remediation queue");
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void load();
  }, [load]);

  const findings = useMemo(
    () =>
      flattenFindings(details).filter(
        (finding) => (finding.remediation_status || "open").toLowerCase() !== "closed",
      ),
    [details],
  );
  const retests = useMemo<FlatRetest[]>(() => flattenRetests(details), [details]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return findings.filter((finding) => {
      if (severity !== "all" && finding.severity?.toLowerCase() !== severity) return false;
      if (!needle) return true;
      return [
        finding.name,
        finding.assigned_owner,
        finding.ticket_reference,
        finding.target_url,
        finding.recommendation,
      ].some((value) =>
        String(value ?? "")
          .toLowerCase()
          .includes(needle),
      );
    });
  }, [findings, severity, query]);

  const openCritical = findings.filter((finding) => finding.severity === "critical").length;
  const assigned = findings.filter((finding) => finding.assigned_owner).length;
  const dated = findings.filter((finding) => finding.target_date).length;
  const ticketed = findings.filter((finding) => finding.ticket_reference).length;

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Risk reduction"
        title="Remediation"
        description="A queue derived from vulnerability records, ownership, target dates, and ticket references already stored in assessments."
        actions={
          <button
            onClick={() => exportCsv(filtered)}
            disabled={!filtered.length}
            className="btn btn-secondary btn-sm"
          >
            <Download className="w-3.5 h-3.5" /> Export queue
          </button>
        }
      />

      <InlineNotice tone="warning" title="Read-only remediation state">
        The backend has no remediation update, owner assignment, or ticketing endpoint. Existing
        values are displayed; nothing here can mark a finding as fixed.
      </InlineNotice>

      {loading ? (
        <SectionCard
          title="Loading remediation"
          subtitle="Fetching recorded remediation data"
          bodyClassName="p-0"
        >
          <LoadingState label="Loading remediation queue" />
        </SectionCard>
      ) : error ? (
        <SectionCard
          title="Unable to load remediation"
          subtitle="Remediation data could not be retrieved"
          bodyClassName="p-0"
        >
          <ErrorState message={error} onRetry={() => void load()} />
        </SectionCard>
      ) : details.length === 0 || findings.length === 0 ? (
        <SectionCard
          title="Remediation queue"
          subtitle="No open findings available"
          bodyClassName="p-0"
        >
          <EmptyPanel
            icon={ShieldCheck}
            title="No remediation queue"
            description="Open findings from completed assessments will appear here."
            actionLabel="View scans"
            actionHref="/dashboard/scans"
          />
        </SectionCard>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {[
              ["Open findings", findings.length],
              ["Critical", openCritical],
              ["Assigned", assigned],
              ["Targeted / ticketed", `${dated} / ${ticketed}`],
            ].map(([label, value]) => (
              <div key={label} className="app-panel p-4">
                <p className="app-kicker">{label}</p>
                <p
                  className="mt-2 text-[22px] font-semibold"
                  style={{
                    color:
                      label === "Critical" && Number(value) > 0
                        ? "var(--danger)"
                        : "var(--text-primary)",
                  }}
                >
                  {value}
                </p>
              </div>
            ))}
          </div>

          <SectionCard
            title="Filters"
            subtitle={`${filtered.length} of ${findings.length} open findings`}
            bodyClassName="p-4"
          >
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex flex-wrap gap-1.5">
                {["all", "critical", "high", "medium", "low", "info"].map((value) => (
                  <button
                    key={value}
                    onClick={() => setSeverity(value)}
                    className="chip capitalize"
                    style={{
                      background: severity === value ? "var(--primary-subtle)" : "transparent",
                      color: severity === value ? "var(--primary)" : "var(--text-muted)",
                      border: `1px solid ${severity === value ? "var(--primary-glow)" : "var(--border)"}`,
                    }}
                  >
                    {value}
                  </button>
                ))}
              </div>
              <label className="relative ml-auto min-w-[220px] flex-1 sm:max-w-xs">
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 w-3.5 h-3.5 -translate-y-1/2"
                  style={{ color: "var(--text-dim)" }}
                />
                <input
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Search owner, ticket, finding…"
                  className="input py-1.5 pl-9 text-base"
                  style={{ background: "var(--bg-inset)" }}
                />
              </label>
            </div>
          </SectionCard>

          <SectionCard
            title="Remediation queue"
            subtitle="Current values recorded in scan results"
            bodyClassName="p-0"
          >
            <div className="overflow-x-auto">
              <table className="w-full app-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Target</th>
                    <th>Owner</th>
                    <th>Target date</th>
                    <th>Ticket</th>
                    <th>Status</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((finding, index) => {
                    const relatedRetests = retests.filter(
                      (retest) =>
                        retest.vuln_id === finding.vuln_id && retest.scan_id === finding.scan_id,
                    );
                    return (
                      <tr key={`${finding.scan_id}-${finding.vuln_id}-${index}`}>
                        <td>
                          <SeverityPill severity={finding.severity} />
                        </td>
                        <td>
                          <p
                            className="max-w-[260px] truncate text-[12px] font-medium"
                            style={{ color: "var(--text-primary)" }}
                          >
                            {finding.name}
                          </p>
                          <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                            CVSS {finding.cvss_score || "—"}
                          </p>
                        </td>
                        <td>
                          <p
                            className="max-w-[180px] truncate text-[11px]"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            {hostOf(finding.target_url)}
                          </p>
                          <p className="app-mono text-[9px]" style={{ color: "var(--text-dim)" }}>
                            {shortId(finding.scan_id)}
                          </p>
                        </td>
                        <td>
                          <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                            {finding.assigned_owner || "Not assigned"}
                          </span>
                        </td>
                        <td>
                          <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                            {finding.target_date ? formatDate(finding.target_date) : "Not set"}
                          </span>
                        </td>
                        <td>
                          <span
                            className="app-mono text-[10px]"
                            style={{ color: "var(--text-muted)" }}
                          >
                            {finding.ticket_reference || "—"}
                          </span>
                        </td>
                        <td>
                          <div className="space-y-1">
                            <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                              {titleCase(finding.remediation_status || "open")}
                            </span>
                            {relatedRetests.length > 0 && (
                              <StatusPill status={relatedRetests[0].result} showDot={false} />
                            )}
                          </div>
                        </td>
                        <td>
                          <Link
                            href={`/dashboard/scans/${finding.scan_id}`}
                            className="btn btn-xs btn-ghost"
                          >
                            Assessment
                          </Link>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </SectionCard>

          {!!retests.length && (
            <SectionCard
              title="Retest history"
              subtitle="Recorded remediation verification results"
              bodyClassName="p-0"
            >
              <div className="overflow-x-auto">
                <table className="w-full app-table">
                  <thead>
                    <tr>
                      <th>Finding</th>
                      <th>Target</th>
                      <th>Remediated</th>
                      <th>Retested</th>
                      <th>Result</th>
                      <th>Closure</th>
                    </tr>
                  </thead>
                  <tbody>
                    {retests.map((retest, index) => (
                      <tr key={`${retest.scan_id}-${retest.vuln_id}-${index}`}>
                        <td>
                          <span
                            className="app-mono text-[10px]"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            {retest.vuln_id}
                          </span>
                        </td>
                        <td className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {hostOf(retest.target_url)}
                        </td>
                        <td className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {formatDate(retest.remediation_date)}
                        </td>
                        <td className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {formatDate(retest.retest_date)}
                        </td>
                        <td>
                          <StatusPill status={retest.result} showDot={false} />
                        </td>
                        <td className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {titleCase(retest.closure_status)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </SectionCard>
          )}
        </>
      )}
    </div>
  );
}
