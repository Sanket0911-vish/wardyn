"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, BarChart3, Clock3, Globe2, Plus, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useAuth } from "@/contexts/auth-context";
import { StatCard } from "@/app/components/dashboard/StatCard";
import {
  EmptyPanel,
  ErrorState,
  LoadingState,
  PageHeader,
  SectionCard,
} from "@/app/components/dashboard/ui";
import {
  SEVERITIES,
  SEVERITY_META,
  emptySeveritySummary,
  fetchScans,
  flattenFindings,
  groupTargets,
  gradeOf,
  hostOf,
  scoreOf,
  severitySummary,
  timeAgo,
  totalFindings,
  durationLabel,
  type ScanReport,
} from "@/lib/vapt-data";

export default function AnalyticsPage() {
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
      setError(err instanceof Error ? err.message : "Unable to load analytics");
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void load();
  }, [load]);

  const data = useMemo(() => {
    const completed = scans.filter((scan) => scan.status === "completed");
    const severity = completed.reduce((total, scan) => {
      const current = severitySummary(scan);
      for (const key of SEVERITIES) total[key] += current[key];
      return total;
    }, emptySeveritySummary());
    const score = completed.length
      ? Math.round(completed.reduce((sum, scan) => sum + scoreOf(scan), 0) / completed.length)
      : 0;
    const durations = completed
      .filter((scan) => scan.scan_start && scan.scan_end)
      .map(
        (scan) => (new Date(scan.scan_end).getTime() - new Date(scan.scan_start).getTime()) / 1000,
      )
      .filter((value) => Number.isFinite(value) && value >= 0);
    const avgDuration = durations.length
      ? durations.reduce((sum, value) => sum + value, 0) / durations.length
      : 0;

    const timeline = [...completed]
      .sort((a, b) => new Date(a.scan_start).getTime() - new Date(b.scan_start).getTime())
      .map((scan) => ({
        target: hostOf(scan.target_url),
        date: timeAgo(scan.scan_start),
        score: scoreOf(scan),
        findings: totalFindings(scan),
      }))
      .slice(-12);

    const distribution = SEVERITIES.filter((key) => severity[key] > 0).map((key) => ({
      name: SEVERITY_META[key].label,
      value: severity[key],
      color: SEVERITY_META[key].color,
    }));

    const findings = flattenFindings(completed);
    const scanners = Object.entries(
      findings.reduce<Record<string, number>>((acc, finding) => {
        const name = finding.scanner || "unattributed";
        acc[name] = (acc[name] ?? 0) + 1;
        return acc;
      }, {}),
    )
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);

    return {
      completed,
      severity,
      score,
      avgDuration,
      timeline,
      distribution,
      scanners,
      targets: groupTargets(scans),
    };
  }, [scans]);

  if (loading)
    return (
      <div className="app-panel">
        <LoadingState label="Loading analytics" />
      </div>
    );
  if (error)
    return (
      <div className="app-panel">
        <ErrorState message={error} onRetry={() => void load()} />
      </div>
    );

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Intelligence"
        title="Analytics"
        description="Trends, distribution, and performance calculated from completed assessments."
        actions={
          <Link href="/dashboard/scans/new" className="btn btn-primary btn-sm">
            <Plus className="w-3.5 h-3.5" /> New scan
          </Link>
        }
      />

      {data.completed.length === 0 ? (
        <div className="app-panel">
          <EmptyPanel
            icon={BarChart3}
            title="Analytics will appear after a completed scan"
            description="This workspace contains no completed assessments yet. No trend lines or sample metrics are shown."
            actionLabel="Start a scan"
            actionHref="/dashboard/scans/new"
          />
        </div>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              title="Avg score"
              value={data.score}
              icon={ShieldCheck}
              iconColor={gradeOf(data.score).color}
              iconBg="var(--bg-inset)"
              subtitle="Completed scans"
            />
            <StatCard
              title="Findings"
              value={SEVERITIES.reduce((sum, key) => sum + data.severity[key], 0)}
              icon={Activity}
              iconColor="var(--danger)"
              iconBg="var(--danger-subtle)"
            />
            <StatCard
              title="Avg duration"
              value={durationLabel(
                new Date(Date.now() - data.avgDuration * 1000).toISOString(),
                new Date().toISOString(),
              )}
              icon={Clock3}
              iconColor="var(--primary)"
              iconBg="var(--primary-subtle)"
            />
            <StatCard
              title="Targets"
              value={data.targets.length}
              icon={Globe2}
              iconColor="var(--purple)"
              iconBg="var(--purple-subtle)"
              subtitle="Unique hosts"
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <SectionCard
              title="Posture over time"
              subtitle="Score and findings by completed assessment"
              className="lg:col-span-2"
              bodyClassName="p-5"
            >
              <div style={{ height: 284 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={data.timeline}
                    margin={{ top: 8, right: 8, left: -12, bottom: 0 }}
                  >
                    <defs>
                      <linearGradient id="scoreFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="var(--primary)" stopOpacity={0.24} />
                        <stop offset="95%" stopColor="var(--primary)" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid
                      strokeDasharray="3 3"
                      stroke="var(--chart-grid)"
                      vertical={false}
                    />
                    <XAxis
                      dataKey="target"
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: "var(--text-dim)", fontSize: 10 }}
                      interval={0}
                      angle={-18}
                      textAnchor="end"
                      height={58}
                    />
                    <YAxis
                      domain={[0, 100]}
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: "var(--text-dim)", fontSize: 10 }}
                    />
                    <Tooltip
                      contentStyle={{
                        background: "var(--chart-tooltip-bg)",
                        border: "1px solid var(--chart-tooltip-border)",
                        borderRadius: 10,
                        fontSize: 11,
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="score"
                      name="Score"
                      stroke="var(--primary)"
                      strokeWidth={2}
                      fill="url(#scoreFill)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </SectionCard>

            <SectionCard
              title="Severity mix"
              subtitle="All completed assessments"
              bodyClassName="p-5"
            >
              {data.distribution.length ? (
                <div className="flex h-[284px] flex-col">
                  <div className="min-h-0 flex-1">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={data.distribution}
                          dataKey="value"
                          nameKey="name"
                          innerRadius={58}
                          outerRadius={86}
                          paddingAngle={3}
                          stroke="none"
                        >
                          {data.distribution.map((entry) => (
                            <Cell key={entry.name} fill={entry.color} />
                          ))}
                        </Pie>
                        <Tooltip
                          contentStyle={{
                            background: "var(--chart-tooltip-bg)",
                            border: "1px solid var(--chart-tooltip-border)",
                            borderRadius: 10,
                            fontSize: 11,
                          }}
                        />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    {data.distribution.map((entry) => (
                      <div
                        key={entry.name}
                        className="flex items-center gap-2 text-[10px]"
                        style={{ color: "var(--text-muted)" }}
                      >
                        <span
                          className="h-2 w-2 rounded-full"
                          style={{ background: entry.color }}
                        />
                        {entry.name}{" "}
                        <strong style={{ color: "var(--text-primary)" }}>{entry.value}</strong>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <EmptyPanel
                  icon={ShieldCheck}
                  title="No findings recorded"
                  description="Completed scans with zero findings produce an empty distribution."
                />
              )}
            </SectionCard>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <SectionCard
              title="Findings by scanner"
              subtitle="Attributed detection modules"
              bodyClassName="p-5"
            >
              {data.scanners.length ? (
                <div style={{ height: 260 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={data.scanners}
                      layout="vertical"
                      margin={{ left: 12, right: 12 }}
                    >
                      <CartesianGrid
                        strokeDasharray="3 3"
                        stroke="var(--chart-grid)"
                        horizontal={false}
                      />
                      <XAxis
                        type="number"
                        allowDecimals={false}
                        axisLine={false}
                        tickLine={false}
                        tick={{ fill: "var(--text-dim)", fontSize: 10 }}
                      />
                      <YAxis
                        type="category"
                        dataKey="name"
                        width={110}
                        axisLine={false}
                        tickLine={false}
                        tick={{ fill: "var(--text-muted)", fontSize: 10 }}
                      />
                      <Tooltip
                        contentStyle={{
                          background: "var(--chart-tooltip-bg)",
                          border: "1px solid var(--chart-tooltip-border)",
                          borderRadius: 10,
                          fontSize: 11,
                        }}
                      />
                      <Bar
                        dataKey="count"
                        name="Findings"
                        fill="var(--accent)"
                        radius={[0, 5, 5, 0]}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <EmptyPanel
                  icon={BarChart3}
                  title="No scanner attribution"
                  description="Scanner attribution appears when findings include a source module."
                />
              )}
            </SectionCard>

            <SectionCard
              title="Target leaderboard"
              subtitle="Grouped from recorded scan history"
              bodyClassName="p-0"
            >
              <div className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                {data.targets.slice(0, 8).map((target, index) => (
                  <div key={target.host} className="flex items-center gap-3 px-5 py-3">
                    <span
                      className="grid h-6 w-6 place-items-center rounded-md text-[10px] font-semibold"
                      style={{ background: "var(--bg-inset)", color: "var(--text-dim)" }}
                    >
                      {index + 1}
                    </span>
                    <div className="min-w-0 flex-1">
                      <p
                        className="truncate text-[12px] font-medium"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {target.host}
                      </p>
                      <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                        {target.scans} scan{target.scans === 1 ? "" : "s"} · last{" "}
                        {timeAgo(target.latest)}
                      </p>
                    </div>
                    <div className="text-right">
                      <p
                        className="text-[13px] font-semibold"
                        style={{ color: gradeOf(target.score).color }}
                      >
                        {target.score}
                      </p>
                      <p className="text-[9px]" style={{ color: "var(--text-dim)" }}>
                        {target.findings} findings
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </SectionCard>
          </div>
        </>
      )}
    </div>
  );
}
