"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { CheckCircle2, ShieldCheck, Target } from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import {
  EmptyPanel,
  ErrorState,
  InlineNotice,
  LoadingState,
  PageHeader,
  SectionCard,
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

export default function RetestsPage() {
  const { user } = useAuth();
  const [details, setDetails] = useState<ScanReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [result, setResult] = useState("all");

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
      setError(err instanceof Error ? err.message : "Unable to load retests");
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void load();
  }, [load]);

  const retests = useMemo<FlatRetest[]>(() => flattenRetests(details), [details]);
  const findings = useMemo<FlatFinding[]>(() => flattenFindings(details), [details]);

  const results = useMemo(
    () => Array.from(new Set(retests.map((retest) => retest.result || "unknown"))).sort(),
    [retests],
  );

  const filtered = useMemo(
    () =>
      result === "all"
        ? retests
        : retests.filter((retest) => (retest.result || "unknown") === result),
    [retests, result],
  );

  const passed = retests.filter((retest) =>
    /pass|fixed|resolved|closed/i.test(retest.result || ""),
  ).length;
  const failed = retests.filter((retest) =>
    /fail|open|remaining|vulnerable/i.test(retest.result || ""),
  ).length;
  const closed = retests.filter((retest) => /close/i.test(retest.closure_status || "")).length;

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Verification"
        title="Retests"
        description="Verification outcomes recorded in assessment data, linked back to original findings and evidence references."
        actions={
          <Link href="/dashboard/remediation" className="btn btn-secondary btn-sm">
            Remediation queue
          </Link>
        }
      />

      <InlineNotice tone="info" title="No retest execution endpoint">
        This index is read-only. Wardyn does not currently expose an API to trigger retests, upload
        retest proof, or mutate closure state.
      </InlineNotice>

      {loading ? (
        <div className="app-panel">
          <LoadingState label="Loading retest records" />
        </div>
      ) : error ? (
        <div className="app-panel">
          <ErrorState message={error} onRetry={() => void load()} />
        </div>
      ) : retests.length === 0 ? (
        <div className="app-panel">
          <EmptyPanel
            icon={ShieldCheck}
            title="No retests recorded"
            description="Retest results appear here when an assessment contains remediation verification records."
            actionLabel="View findings"
            actionHref="/dashboard/findings"
          />
        </div>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-3">
            {(
              [
                ["Recorded retests", retests.length, Target],
                ["Passed", passed, CheckCircle2],
                ["Closed", closed, ShieldCheck],
              ] as const
            ).map(([label, value, Icon]) => (
              <div key={label} className="app-panel p-4">
                <div className="flex items-center justify-between">
                  <p className="app-kicker">{label}</p>
                  <Icon className="w-4 h-4" style={{ color: "var(--primary)" }} />
                </div>
                <p
                  className="mt-2 text-[22px] font-semibold"
                  style={{
                    color: label === "Passed" && failed ? "var(--danger)" : "var(--text-primary)",
                  }}
                >
                  {String(value)}
                </p>
              </div>
            ))}
          </div>

          <SectionCard
            title="Filters"
            subtitle={`${filtered.length} of ${retests.length} records`}
            bodyClassName="p-4"
          >
            <div className="flex flex-wrap gap-1.5">
              {["all", ...results].map((value) => (
                <button
                  key={value}
                  onClick={() => setResult(value)}
                  className="chip capitalize"
                  style={{
                    background: result === value ? "var(--primary-subtle)" : "transparent",
                    color: result === value ? "var(--primary)" : "var(--text-muted)",
                    border: `1px solid ${result === value ? "var(--primary-glow)" : "var(--border)"}`,
                  }}
                >
                  {value}
                </button>
              ))}
            </div>
          </SectionCard>

          <SectionCard
            title="Retest register"
            subtitle="Full audit trail from stored scan data"
            bodyClassName="p-0"
          >
            <div className="overflow-x-auto">
              <table className="w-full app-table">
                <thead>
                  <tr>
                    <th>Finding</th>
                    <th>Target</th>
                    <th>Remediation date</th>
                    <th>Retest date</th>
                    <th>Result</th>
                    <th>Remaining risk</th>
                    <th>Closure</th>
                    <th>Evidence reference</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((retest, index) => {
                    const finding = findings.find(
                      (item) => item.vuln_id === retest.vuln_id && item.scan_id === retest.scan_id,
                    );
                    return (
                      <tr key={`${retest.scan_id}-${retest.vuln_id}-${index}`}>
                        <td>
                          <p
                            className="max-w-[240px] truncate text-[12px] font-medium"
                            style={{ color: "var(--text-primary)" }}
                          >
                            {finding?.name || retest.vuln_id}
                          </p>
                          <p className="app-mono text-[9px]" style={{ color: "var(--text-dim)" }}>
                            {shortId(retest.scan_id)}
                          </p>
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
                          {titleCase(retest.remaining_risk)}
                        </td>
                        <td className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {titleCase(retest.closure_status)}
                        </td>
                        <td>
                          <span
                            className="app-mono max-w-[160px] truncate text-[10px]"
                            style={{ color: "var(--text-dim)" }}
                          >
                            {retest.evidence_ref || "Not recorded"}
                          </span>
                        </td>
                        <td>
                          <Link
                            href={`/dashboard/scans/${retest.scan_id}`}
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
        </>
      )}
    </div>
  );
}
