"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { motion } from "framer-motion";
import Link from "next/link";
import {
  Activity,
  ArrowRight,
  BarChart3,
  CheckCircle2,
  FileText,
  Plus,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useAuth } from "@/contexts/auth-context";
import {
  EmptyPanel,
  ErrorState,
  LoadingState,
  PageHeader,
  ScoreGauge,
  SectionCard,
  SeverityBar,
  StatusPill,
} from "@/app/components/dashboard/ui";
import {
  SEVERITIES,
  emptySeveritySummary,
  fetchScans,
  groupTargets,
  gradeOf,
  hostOf,
  isActiveStatus,
  scoreOf,
  severitySummary,
  shortId,
  timeAgo,
  totalFindings,
  type ScanReport,
} from "@/lib/vapt-data";

function monthKey(iso: string) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleDateString("en-US", { month: "short" });
}

export default function DashboardPage() {
  const { user } = useAuth();
  const [scans, setScans] = useState<ScanReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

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
    const findings = SEVERITIES.reduce((sum, key) => sum + severity[key], 0);
    const score = completed.length
      ? Math.round(completed.reduce((sum, scan) => sum + scoreOf(scan), 0) / completed.length)
      : 0;
    const targets = groupTargets(scans);
    const months = new Map<string, { month: string; scans: number; findings: number }>();
    for (const scan of completed) {
      const key = monthKey(scan.scan_start);
      if (!key) continue;
      const bucket = months.get(key) ?? { month: key, scans: 0, findings: 0 };
      bucket.scans += 1;
      bucket.findings += totalFindings(scan);
      months.set(key, bucket);
    }
    return {
      completed,
      active,
      failed,
      severity,
      findings,
      score,
      targets,
      trend: Array.from(months.values()).slice(-6),
      recent: [...scans]
        .sort((a, b) => new Date(b.scan_start).getTime() - new Date(a.scan_start).getTime())
        .slice(0, 5),
    };
  }, [scans]);

  const grade = gradeOf(stats.score);
  const firstName = user?.displayName?.split(" ")[0] ?? user?.email?.split("@")[0] ?? "there";

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Security overview"
        title={scans.length ? `Welcome back, ${firstName}` : `Welcome to Wardyn, ${firstName}`}
        description={
          scans.length
            ? "A live view of your assessment posture, built only from recorded scan data."
            : "Your workspace is ready. Start an authorized assessment to generate real security intelligence."
        }
        actions={
          <>
            <Link href="/dashboard/findings" className="btn btn-secondary btn-sm">
              <ShieldAlert className="w-3.5 h-3.5" /> Findings
            </Link>
            <Link href="/dashboard/scans/new" className="btn btn-primary btn-sm">
              <Plus className="w-3.5 h-3.5" /> New Scan
            </Link>
          </>
        }
      />

      {loading ? (
        <div className="app-panel">
          <LoadingState label="Loading security overview" />
        </div>
      ) : error ? (
        <div className="app-panel">
          <ErrorState message={error} onRetry={() => void load()} />
        </div>
      ) : scans.length === 0 ? (
        <motion.div
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          className="space-y-6"
        >
          <section className="app-hero px-6 py-14 text-center sm:px-10 sm:py-16">
            <div className="relative z-10 mx-auto max-w-2xl">
              <div
                className="mx-auto mb-5 grid h-14 w-14 place-items-center rounded-2xl"
                style={{
                  background: "var(--primary-subtle)",
                  border: "1px solid var(--primary-glow)",
                }}
              >
                <Radar className="w-7 h-7" style={{ color: "var(--primary)" }} />
              </div>
              <h2
                className="text-[22px] font-semibold sm:text-[26px]"
                style={{ color: "var(--text-primary)" }}
              >
                Begin your first assessment
              </h2>
              <p
                className="mx-auto mt-3 max-w-xl text-[13px] leading-relaxed"
                style={{ color: "var(--text-muted)" }}
              >
                Wardyn runs authorized web application assessments and turns verified results into
                evidence-backed findings, AI analysis, and enterprise reports.
              </p>
              <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
                <Link href="/dashboard/scans/new" className="btn btn-primary btn-md">
                  <Plus className="w-4 h-4" /> Start authorized scan
                </Link>
                <Link href="/dashboard/reports" className="btn btn-secondary btn-md">
                  <FileText className="w-4 h-4" /> View report center
                </Link>
              </div>
            </div>
          </section>

          <div className="grid gap-4 md:grid-cols-3">
            {[
              {
                icon: ShieldCheck,
                title: "Evidence-backed findings",
                copy: "Every finding carries scanner, URL, parameter, and recorded proof where available.",
              },
              {
                icon: Sparkles,
                title: "Grounded AI analysis",
                copy: "Risk narratives and next steps are derived from the selected scan only.",
              },
              {
                icon: FileText,
                title: "Enterprise reporting",
                copy: "Generate immutable PDF snapshots with options and review metadata.",
              },
            ].map((item) => (
              <div key={item.title} className="app-panel app-focus p-5">
                <div
                  className="mb-4 grid h-9 w-9 place-items-center rounded-lg"
                  style={{ background: "var(--primary-subtle)" }}
                >
                  <item.icon className="w-4 h-4" style={{ color: "var(--primary)" }} />
                </div>
                <h3 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>
                  {item.title}
                </h3>
                <p
                  className="mt-1.5 text-[11px] leading-relaxed"
                  style={{ color: "var(--text-muted)" }}
                >
                  {item.copy}
                </p>
              </div>
            ))}
          </div>
        </motion.div>
      ) : (
        <>
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
            <SectionCard
              title="Security posture"
              subtitle={`${stats.completed.length} completed assessment${stats.completed.length === 1 ? "" : "s"}`}
              bodyClassName="p-5"
            >
              <div className="flex items-center gap-5">
                <ScoreGauge score={stats.score} size={104} />
                <div className="min-w-0 flex-1">
                  <p className="text-[12px] font-medium" style={{ color: grade.color }}>
                    {grade.label} posture
                  </p>
                  <p className="mt-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
                    Derived from severity counts across completed scans.
                  </p>
                  <Link
                    href="/dashboard/analytics"
                    className="mt-3 inline-flex items-center gap-1 text-[11px] font-medium"
                    style={{ color: "var(--primary)" }}
                  >
                    View analytics <ArrowRight className="w-3 h-3" />
                  </Link>
                </div>
              </div>
            </SectionCard>

            <SectionCard
              title="Assessment activity"
              subtitle="Current and historical"
              bodyClassName="p-5"
            >
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="app-kicker">Active</p>
                  <p
                    className="mt-1 text-[26px] font-semibold"
                    style={{
                      color: stats.active.length ? "var(--primary)" : "var(--text-primary)",
                    }}
                  >
                    {stats.active.length}
                  </p>
                </div>
                <div>
                  <p className="app-kicker">Completed</p>
                  <p
                    className="mt-1 text-[26px] font-semibold"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {stats.completed.length}
                  </p>
                </div>
                <div>
                  <p className="app-kicker">Failed</p>
                  <p
                    className="mt-1 text-[18px] font-semibold"
                    style={{ color: stats.failed ? "var(--danger)" : "var(--text-secondary)" }}
                  >
                    {stats.failed}
                  </p>
                </div>
                <div>
                  <p className="app-kicker">Targets</p>
                  <p
                    className="mt-1 text-[18px] font-semibold"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {stats.targets.length}
                  </p>
                </div>
              </div>
            </SectionCard>

            <SectionCard
              title="Finding load"
              subtitle="Across completed assessments"
              bodyClassName="p-5"
            >
              <div className="flex items-baseline justify-between">
                <span
                  className="text-[30px] font-semibold"
                  style={{ color: "var(--text-primary)" }}
                >
                  {stats.findings}
                </span>
                <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>
                  total findings
                </span>
              </div>
              <div className="mt-4">
                <SeverityBar summary={stats.severity} />
              </div>
              <Link
                href="/dashboard/findings"
                className="mt-4 inline-flex items-center gap-1 text-[11px] font-medium"
                style={{ color: "var(--primary)" }}
              >
                Explore findings <ArrowRight className="w-3 h-3" />
              </Link>
            </SectionCard>

            <SectionCard
              title="Recent posture"
              subtitle="Latest completed scan"
              bodyClassName="p-5"
            >
              {stats.completed.length ? (
                (() => {
                  const latest = [...stats.completed].sort(
                    (a, b) => new Date(b.scan_start).getTime() - new Date(a.scan_start).getTime(),
                  )[0];
                  const latestScore = scoreOf(latest);
                  return (
                    <div className="flex h-full flex-col justify-between">
                      <div>
                        <p
                          className="truncate text-[13px] font-medium"
                          style={{ color: "var(--text-primary)" }}
                        >
                          {hostOf(latest.target_url)}
                        </p>
                        <p
                          className="mt-1 text-[10px] app-mono"
                          style={{ color: "var(--text-dim)" }}
                        >
                          {shortId(latest.scan_id)}
                        </p>
                      </div>
                      <div className="mt-5 flex items-end justify-between">
                        <div>
                          <p
                            className="text-[26px] font-semibold"
                            style={{ color: gradeOf(latestScore).color }}
                          >
                            {latestScore}
                          </p>
                          <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                            {timeAgo(latest.scan_start)}
                          </p>
                        </div>
                        <StatusPill status={latest.status} />
                      </div>
                    </div>
                  );
                })()
              ) : (
                <p className="text-[12px]" style={{ color: "var(--text-muted)" }}>
                  No completed assessments yet.
                </p>
              )}
            </SectionCard>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <SectionCard
              title="Assessment volume"
              subtitle="Completed scans and findings by month"
              className="lg:col-span-2"
              action={
                <Link href="/dashboard/analytics" className="btn btn-xs btn-ghost">
                  Details
                </Link>
              }
            >
              {stats.trend.length ? (
                <div style={{ height: 248 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={stats.trend} barGap={6}>
                      <CartesianGrid
                        strokeDasharray="3 3"
                        stroke="var(--chart-grid)"
                        vertical={false}
                      />
                      <XAxis
                        dataKey="month"
                        axisLine={false}
                        tickLine={false}
                        tick={{ fill: "var(--text-dim)", fontSize: 11 }}
                      />
                      <YAxis
                        allowDecimals={false}
                        axisLine={false}
                        tickLine={false}
                        tick={{ fill: "var(--text-dim)", fontSize: 11 }}
                      />
                      <Tooltip
                        cursor={{ fill: "var(--primary-subtle)" }}
                        contentStyle={{
                          background: "var(--chart-tooltip-bg)",
                          border: "1px solid var(--chart-tooltip-border)",
                          borderRadius: 10,
                          fontSize: 11,
                        }}
                      />
                      <Bar
                        dataKey="scans"
                        name="Scans"
                        fill="var(--primary)"
                        radius={[5, 5, 0, 0]}
                      />
                      <Bar
                        dataKey="critical"
                        name="Critical"
                        fill="var(--accent)"
                        radius={[5, 5, 0, 0]}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <EmptyPanel
                  icon={BarChart3}
                  title="No completed scans"
                  description="Monthly posture data appears after an assessment completes."
                />
              )}
            </SectionCard>

            <SectionCard
              title="Active assessments"
              subtitle="Live scan states"
              action={
                <Link href="/dashboard/scans" className="btn btn-xs btn-ghost">
                  All scans
                </Link>
              }
            >
              {stats.active.length ? (
                <div className="space-y-2">
                  {stats.active.map((scan) => (
                    <Link
                      key={scan.scan_id}
                      href={`/dashboard/scans/${scan.scan_id}`}
                      className="app-panel app-focus block p-3 no-underline"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <p
                          className="truncate text-[12px] font-medium"
                          style={{ color: "var(--text-primary)" }}
                        >
                          {hostOf(scan.target_url)}
                        </p>
                        <StatusPill status={scan.status} />
                      </div>
                      <p className="mt-1 app-mono text-[10px]" style={{ color: "var(--text-dim)" }}>
                        {shortId(scan.scan_id)}
                      </p>
                    </Link>
                  ))}
                </div>
              ) : (
                <EmptyPanel
                  icon={Radar}
                  title="No active scans"
                  description="Start an authorized scan to see live assessment status here."
                  actionLabel="New scan"
                  actionHref="/dashboard/scans/new"
                />
              )}
            </SectionCard>
          </div>

          <SectionCard
            title="Recent assessments"
            subtitle="Latest recorded activity"
            action={
              <Link href="/dashboard/scans" className="btn btn-xs btn-ghost">
                View all
              </Link>
            }
            bodyClassName="p-0"
          >
            <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
              {stats.recent.map((scan) => {
                const sev = severitySummary(scan);
                return (
                  <Link
                    key={scan.scan_id}
                    href={`/dashboard/scans/${scan.scan_id}`}
                    className="flex flex-col gap-3 px-5 py-3.5 transition-colors hover:bg-[var(--bg-card-hover)] sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <span
                        className="grid h-8 w-8 shrink-0 place-items-center rounded-lg"
                        style={{ background: "var(--bg-inset)", border: "1px solid var(--border)" }}
                      >
                        {scan.status === "completed" ? (
                          <CheckCircle2 className="w-4 h-4" style={{ color: "var(--success)" }} />
                        ) : (
                          <Activity className="w-4 h-4" style={{ color: "var(--primary)" }} />
                        )}
                      </span>
                      <div className="min-w-0">
                        <p
                          className="truncate text-[12px] font-medium"
                          style={{ color: "var(--text-primary)" }}
                        >
                          {hostOf(scan.target_url)}
                        </p>
                        <p className="app-mono text-[10px]" style={{ color: "var(--text-dim)" }}>
                          {shortId(scan.scan_id)} · {timeAgo(scan.scan_start)}
                        </p>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 sm:justify-end">
                      <SeverityBar summary={sev} compact />
                      <StatusPill status={scan.status} />
                    </div>
                  </Link>
                );
              })}
            </div>
          </SectionCard>
        </>
      )}
    </div>
  );
}
