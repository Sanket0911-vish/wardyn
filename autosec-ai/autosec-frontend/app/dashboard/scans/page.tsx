"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  Plus,
  RefreshCw,
  ScanSearch,
  ShieldCheck,
  Target,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import { DataTable, type Column } from "@/app/components/dashboard/DataTable";
import { StatCard } from "@/app/components/dashboard/StatCard";
import {
  EmptyPanel,
  ErrorState,
  LoadingState,
  PageHeader,
  SectionCard,
  SeverityBar,
  StatusPill,
} from "@/app/components/dashboard/ui";
import {
  SEVERITIES,
  emptySeveritySummary,
  fetchScans,
  gradeOf,
  hostOf,
  isActiveStatus,
  scoreOf,
  severitySummary,
  shortId,
  timeAgo,
  durationLabel,
  type ScanReport,
} from "@/lib/vapt-data";

type Row = ScanReport & { score: number };

const FILTERS = [
  { label: "All", value: "all" },
  { label: "Active", value: "active" },
  { label: "Completed", value: "completed" },
  { label: "Failed", value: "failed" },
] as const;

export default function ScansPage() {
  const { user } = useAuth();
  const [scans, setScans] = useState<ScanReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<(typeof FILTERS)[number]["value"]>("all");

  const load = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError("");
    try {
      setScans(await fetchScans(user));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load scans");
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void load();
  }, [load]);

  const stats = useMemo(() => {
    const completed = scans.filter((scan) => scan.status === "completed");
    const active = scans.filter((scan) => isActiveStatus(scan.status));
    const failed = scans.filter((scan) => scan.status === "failed").length;
    const severity = completed.reduce((total, scan) => {
      const current = severitySummary(scan);
      for (const key of SEVERITIES) total[key] += current[key];
      return total;
    }, emptySeveritySummary());
    const score = completed.length
      ? Math.round(completed.reduce((sum, scan) => sum + scoreOf(scan), 0) / completed.length)
      : 0;
    return { completed, active, failed, severity, score };
  }, [scans]);

  const filtered = useMemo(
    () =>
      scans.filter((scan) => {
        if (filter === "active") return isActiveStatus(scan.status);
        if (filter === "completed") return scan.status === "completed";
        if (filter === "failed") return scan.status === "failed";
        return true;
      }),
    [scans, filter],
  );

  const columns: Column<Row>[] = [
    {
      key: "target_url",
      label: "Target",
      sortable: true,
      render: (scan) => (
        <Link
          href={`/dashboard/scans/${scan.scan_id}`}
          className="flex items-center gap-3 no-underline"
        >
          <span
            className="grid h-8 w-8 shrink-0 place-items-center rounded-lg text-[11px] font-semibold"
            style={{ background: "var(--primary-subtle)", color: "var(--primary)" }}
          >
            {(hostOf(scan.target_url)[0] ?? "?").toUpperCase()}
          </span>
          <span className="min-w-0">
            <span
              className="block truncate text-[12px] font-medium"
              style={{ color: "var(--text-primary)" }}
            >
              {hostOf(scan.target_url)}
            </span>
            <span
              className="block truncate app-mono text-[10px]"
              style={{ color: "var(--text-dim)" }}
            >
              {shortId(scan.scan_id)}
            </span>
          </span>
        </Link>
      ),
    },
    {
      key: "status",
      label: "Status",
      sortable: true,
      render: (scan) => <StatusPill status={scan.status} />,
    },
    {
      key: "severity_summary",
      label: "Findings",
      sortable: true,
      render: (scan) =>
        scan.status === "completed" ? (
          <div className="w-40">
            <SeverityBar summary={severitySummary(scan)} compact />
          </div>
        ) : (
          <span style={{ color: "var(--text-dim)" }}>—</span>
        ),
    },
    {
      key: "score",
      label: "Score",
      sortable: true,
      render: (scan) =>
        scan.status !== "completed" ? (
          <span style={{ color: "var(--text-dim)" }}>—</span>
        ) : (
          <span className="text-[13px] font-semibold" style={{ color: gradeOf(scan.score).color }}>
            {scan.score}
          </span>
        ),
    },
    {
      key: "duration",
      label: "Duration",
      render: (scan) => (
        <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
          {durationLabel(scan.scan_start, scan.scan_end)}
        </span>
      ),
    },
    {
      key: "scan_start",
      label: "Started",
      sortable: true,
      render: (scan) => (
        <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>
          {timeAgo(scan.scan_start)}
        </span>
      ),
    },
    {
      key: "actions",
      label: "",
      render: (scan) => (
        <Link href={`/dashboard/scans/${scan.scan_id}`} className="btn btn-xs btn-ghost">
          Open
        </Link>
      ),
    },
  ];

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Assessment pipeline"
        title="Scans"
        description="Monitor authorized assessments, inspect findings, and move into evidence or reports."
        actions={
          <>
            <button
              onClick={() => void load()}
              className="btn btn-secondary btn-sm"
              aria-label="Refresh scans"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            </button>
            <Link href="/dashboard/scans/new" className="btn btn-primary btn-sm">
              <Plus className="w-3.5 h-3.5" /> New Scan
            </Link>
          </>
        }
      />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          title="Total scans"
          value={scans.length}
          icon={ScanSearch}
          iconColor="var(--primary)"
          iconBg="var(--primary-subtle)"
        />
        <StatCard
          title="Active"
          value={stats.active.length}
          icon={Activity}
          iconColor="var(--purple)"
          iconBg="var(--purple-subtle)"
        />
        <StatCard
          title="Critical findings"
          value={stats.severity.critical}
          icon={AlertTriangle}
          iconColor={stats.severity.critical ? "var(--danger)" : "var(--success)"}
          iconBg={stats.severity.critical ? "var(--danger-subtle)" : "var(--success-subtle)"}
        />
        <StatCard
          title="Average score"
          value={stats.score}
          icon={ShieldCheck}
          iconColor={gradeOf(stats.score).color}
          iconBg="var(--bg-inset)"
          subtitle="Completed scans"
        />
      </div>

      {loading ? (
        <SectionCard
          title="Loading scans"
          subtitle="Fetching assessment records"
          bodyClassName="p-0"
        >
          <LoadingState label="Loading scans" />
        </SectionCard>
      ) : error ? (
        <SectionCard
          title="Unable to load scans"
          subtitle="Assessment records could not be retrieved"
          bodyClassName="p-0"
        >
          <ErrorState message={error} onRetry={() => void load()} />
        </SectionCard>
      ) : scans.length === 0 ? (
        <SectionCard
          title="Scan history"
          subtitle="No assessments recorded yet"
          bodyClassName="p-0"
        >
          <EmptyPanel
            icon={Target}
            title="No assessments recorded"
            description="Start an authorized scan to build your assessment history. No data is generated until the backend returns a real result."
            actionLabel="Start your first scan"
            actionHref="/dashboard/scans/new"
          />
        </SectionCard>
      ) : (
        <SectionCard
          title="Scan history"
          subtitle="Filter, search, and open assessment records"
          bodyClassName="p-0"
        >
          <div className="flex flex-col gap-3 border-b border-[var(--border)] px-5 py-4 sm:px-6">
            <div className="flex flex-wrap items-center gap-2">
              {FILTERS.map((item) => (
                <button
                  key={item.value}
                  onClick={() => setFilter(item.value)}
                  className="chip"
                  style={{
                    background: filter === item.value ? "var(--primary-subtle)" : "transparent",
                    color: filter === item.value ? "var(--primary)" : "var(--text-muted)",
                    border: `1px solid ${filter === item.value ? "var(--primary-glow)" : "var(--border)"}`,
                  }}
                >
                  {item.label}
                </button>
              ))}
              <span className="ml-auto text-[11px] text-[var(--text-dim)]">
                {filtered.length} shown
              </span>
            </div>
          </div>
          <DataTable
            columns={columns}
            data={filtered.map((scan) => ({ ...scan, score: scoreOf(scan) })) as Row[]}
            pageSize={12}
            searchable
            searchPlaceholder="Search targets or scan IDs…"
            searchKey="target_url"
            emptyMessage="No scans match this filter."
          />
        </SectionCard>
      )}
    </div>
  );
}
