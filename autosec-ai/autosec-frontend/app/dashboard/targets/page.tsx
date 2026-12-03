"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { ArrowUpRight, Clock3, ExternalLink, Globe2, Search } from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import {
  EmptyPanel,
  ErrorState,
  LoadingState,
  PageHeader,
  ScoreGauge,
  SectionCard,
  SeverityBar,
  InlineNotice,
} from "@/app/components/dashboard/ui";
import {
  fetchScans,
  formatDate,
  gradeOf,
  groupTargets,
  hostOf,
  scoreOf,
  severitySummary,
  shortId,
  type ScanReport,
} from "@/lib/vapt-data";

export default function TargetsPage() {
  const { user } = useAuth();
  const [scans, setScans] = useState<ScanReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");

  const load = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError("");
    try {
      setScans(await fetchScans(user));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load targets");
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void load();
  }, [load]);

  const targets = useMemo(() => {
    const groups = groupTargets(scans);
    return groups.map((group) => {
      const related = scans.filter((scan) => hostOf(scan.target_url) === group.host);
      const latest = [...related].sort(
        (a, b) => new Date(b.scan_start).getTime() - new Date(a.scan_start).getTime(),
      )[0];
      return { ...group, latest };
    });
  }, [scans]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return targets;
    return targets.filter((target) =>
      [target.host, target.latest?.application_name, target.latest?.client_name].some((value) =>
        String(value ?? "")
          .toLowerCase()
          .includes(needle),
      ),
    );
  }, [targets, query]);

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Asset inventory"
        title="Targets"
        description="Hosts and applications observed in your assessment history, grouped from real scan records."
        actions={
          <Link href="/dashboard/scans/new" className="btn btn-primary btn-sm">
            Assess a target <ArrowUpRight className="w-3.5 h-3.5" />
          </Link>
        }
      />

      <InlineNotice tone="info" title="Observed inventory">
        Wardyn currently derives targets from scans. There is no target create/update/delete API, so
        this view is intentionally read-only.
      </InlineNotice>

      {loading ? (
        <div className="app-panel">
          <LoadingState label="Loading target inventory" />
        </div>
      ) : error ? (
        <div className="app-panel">
          <ErrorState message={error} onRetry={() => void load()} />
        </div>
      ) : targets.length === 0 ? (
        <div className="app-panel">
          <EmptyPanel
            icon={Globe2}
            title="No targets observed"
            description="Targets appear here after their first assessment is recorded."
            actionLabel="Start a scan"
            actionHref="/dashboard/scans/new"
          />
        </div>
      ) : (
        <>
          <SectionCard
            title="Target inventory"
            subtitle={`${filtered.length} observed hosts`}
            bodyClassName="p-4"
          >
            <label className="relative block max-w-md">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 w-3.5 h-3.5 -translate-y-1/2"
                style={{ color: "var(--text-dim)" }}
              />
              <input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search hosts, applications, clients…"
                className="input py-1.5 pl-9 text-base"
                style={{ background: "var(--bg-inset)" }}
              />
            </label>
          </SectionCard>

          <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
            {filtered.map((target) => {
              const grade = gradeOf(target.score);
              const summary = severitySummary(target.latest);
              return (
                <SectionCard
                  key={target.host}
                  title={target.host}
                  subtitle={`${target.scans} assessment${target.scans === 1 ? "" : "s"}`}
                  bodyClassName="p-5"
                >
                  <div className="flex items-center justify-between gap-4">
                    <div className="min-w-0">
                      <p
                        className="truncate text-[12px]"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {target.latest?.application_name || "Unnamed application"}
                      </p>
                      <p className="mt-1 truncate text-[11px]" style={{ color: "var(--text-dim)" }}>
                        {target.latest?.client_name || "No client recorded"}
                      </p>
                    </div>
                    <ScoreGauge score={scoreOf(target.latest)} size={88} />
                  </div>

                  <div className="mt-4 grid grid-cols-3 gap-2">
                    {[
                      ["Findings", target.findings],
                      ["Critical", summary.critical],
                      ["Grade", grade.letter],
                    ].map(([label, value]) => (
                      <div
                        key={label}
                        className="rounded-xl p-2.5"
                        style={{ background: "var(--bg-inset)", border: "1px solid var(--border)" }}
                      >
                        <p className="app-kicker">{label}</p>
                        <p
                          className="mt-1 text-[15px] font-semibold"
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

                  <div className="mt-4">
                    <p className="app-kicker mb-2">Latest assessment</p>
                    <SeverityBar summary={summary} compact />
                    <div className="mt-3 flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p
                          className="app-mono truncate text-[10px]"
                          style={{ color: "var(--text-muted)" }}
                        >
                          {shortId(target.latest?.scan_id)}
                        </p>
                        <p
                          className="mt-0.5 flex items-center gap-1 text-[10px]"
                          style={{ color: "var(--text-dim)" }}
                        >
                          <Clock3 className="w-3 h-3" />
                          {formatDate(target.latest?.scan_start)}
                        </p>
                      </div>
                      {target.latest && (
                        <Link
                          href={`/dashboard/findings?scan=${target.latest.scan_id}`}
                          className="btn btn-xs btn-secondary"
                        >
                          Findings <ExternalLink className="w-3 h-3" />
                        </Link>
                      )}
                    </div>
                  </div>
                </SectionCard>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
