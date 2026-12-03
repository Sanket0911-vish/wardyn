"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import Image from "next/image";
import {
  CalendarClock,
  FileText,
  LogOut,
  Mail,
  ScanSearch,
  ShieldCheck,
  User as UserIcon,
} from "lucide-react";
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
  fetchScans,
  formatDate,
  scoreOf,
  shortId,
  timeAgo,
  totalFindings,
  type ScanReport,
} from "@/lib/vapt-data";

export default function ProfilePage() {
  const { user, logout } = useAuth();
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
      setError(err instanceof Error ? err.message : "Unable to load account activity");
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void load();
  }, [load]);

  const stats = useMemo(() => {
    const completed = scans.filter((scan) => scan.status === "completed");
    const average = completed.length
      ? Math.round(completed.reduce((sum, scan) => sum + scoreOf(scan), 0) / completed.length)
      : null;
    const latest = [...scans].sort(
      (a, b) => new Date(b.scan_start).getTime() - new Date(a.scan_start).getTime(),
    )[0];
    return { total: scans.length, completed: completed.length, average, latest };
  }, [scans]);

  if (!user) return null;

  const initials = (user.displayName?.[0] ?? user.email?.[0] ?? "A").toUpperCase();
  const metadata = (
    user as unknown as { metadata?: { creationTime?: string; lastSignInTime?: string } }
  ).metadata;

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Account"
        title="Profile"
        description="Identity details provided by your authentication provider and activity derived from your scan records."
        actions={
          <button onClick={() => void logout()} className="btn btn-secondary btn-sm">
            <LogOut className="w-3.5 h-3.5" /> Sign out
          </button>
        }
      />

      <InlineNotice tone="info" title="Identity-managed account">
        Wardyn does not expose profile update, avatar upload, password, MFA, or session-management
        endpoints. Those controls remain in your identity provider.
      </InlineNotice>

      <SectionCard
        title="Account identity"
        subtitle="Authoritative values from the signed-in session"
        bodyClassName="p-5"
      >
        <div className="flex flex-col gap-5 sm:flex-row sm:items-center">
          {user.photoURL ? (
            <Image
              src={user.photoURL}
              alt="Account avatar"
              width={80}
              height={80}
              unoptimized
              className="h-20 w-20 shrink-0 rounded-2xl object-cover"
              style={{ border: "1px solid var(--border)" }}
            />
          ) : (
            <div
              className="grid h-20 w-20 shrink-0 place-items-center rounded-2xl text-[24px] font-semibold"
              style={{ background: "var(--gradient-primary)", color: "var(--text-on-primary)" }}
            >
              {initials}
            </div>
          )}
          <div className="min-w-0 flex-1">
            <h2
              className="truncate text-[18px] font-semibold"
              style={{ color: "var(--text-primary)" }}
            >
              {user.displayName || "Security user"}
            </h2>
            <p
              className="mt-1 flex items-center gap-1.5 truncate text-[12px]"
              style={{ color: "var(--text-muted)" }}
            >
              <Mail className="w-3.5 h-3.5" />
              {user.email}
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <span
                className="chip"
                style={{ background: "var(--bg-inset)", color: "var(--text-muted)" }}
              >
                <UserIcon className="w-3 h-3" />
                {shortId(user.uid)}
              </span>
              {metadata?.creationTime && (
                <span
                  className="chip"
                  style={{ background: "var(--bg-inset)", color: "var(--text-muted)" }}
                >
                  <CalendarClock className="w-3 h-3" />
                  Joined {formatDate(metadata.creationTime)}
                </span>
              )}
              {metadata?.lastSignInTime && (
                <span
                  className="chip"
                  style={{ background: "var(--bg-inset)", color: "var(--text-muted)" }}
                >
                  <ShieldCheck className="w-3 h-3" />
                  Last sign-in {timeAgo(metadata.lastSignInTime)}
                </span>
              )}
            </div>
          </div>
        </div>
      </SectionCard>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {[
          ["Total assessments", stats.total],
          ["Completed", stats.completed],
          ["Average score", stats.average ?? "—"],
          ["Latest activity", stats.latest ? timeAgo(stats.latest.scan_start) : "—"],
        ].map(([label, value]) => (
          <div key={label} className="app-panel p-4">
            <p className="app-kicker">{label}</p>
            <p className="mt-2 text-[22px] font-semibold" style={{ color: "var(--text-primary)" }}>
              {value}
            </p>
          </div>
        ))}
      </div>

      <SectionCard
        title="Recent assessments"
        subtitle="Your latest real scan records"
        action={
          <Link href="/dashboard/scans" className="btn btn-xs btn-ghost">
            View all
          </Link>
        }
        bodyClassName="p-0"
      >
        {loading ? (
          <LoadingState label="Loading activity" />
        ) : error ? (
          <ErrorState message={error} onRetry={() => void load()} />
        ) : scans.length === 0 ? (
          <EmptyPanel
            icon={ScanSearch}
            title="No assessments yet"
            description="Your scan history will appear here after the first assessment."
            actionLabel="Start a scan"
            actionHref="/dashboard/scans/new"
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full app-table">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Score</th>
                  <th>Findings</th>
                  <th>Started</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {[...scans]
                  .sort(
                    (a, b) => new Date(b.scan_start).getTime() - new Date(a.scan_start).getTime(),
                  )
                  .slice(0, 5)
                  .map((scan) => (
                    <tr key={scan.scan_id}>
                      <td>
                        <p
                          className="max-w-[240px] truncate text-[12px] font-medium"
                          style={{ color: "var(--text-primary)" }}
                        >
                          {scan.target_url}
                        </p>
                        <p className="app-mono text-[9px]" style={{ color: "var(--text-dim)" }}>
                          {shortId(scan.scan_id)}
                        </p>
                      </td>
                      <td>
                        <StatusPill status={scan.status} />
                      </td>
                      <td
                        className="text-[12px] font-semibold"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {scoreOf(scan)}
                      </td>
                      <td className="text-[12px]" style={{ color: "var(--text-muted)" }}>
                        {totalFindings(scan)}
                      </td>
                      <td className="text-[11px]" style={{ color: "var(--text-dim)" }}>
                        {timeAgo(scan.scan_start)}
                      </td>
                      <td>
                        <Link
                          href={`/dashboard/scans/${scan.scan_id}`}
                          className="btn btn-xs btn-ghost"
                        >
                          Open
                        </Link>
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Available reports"
        subtitle="Generated from completed assessments"
        bodyClassName="p-0"
      >
        <EmptyPanel
          icon={FileText}
          title="Create reports from the report center"
          description="Reports are generated on demand and retained for this browser session. No static report inventory is available from the backend."
          actionLabel="Open reports"
          actionHref="/dashboard/reports"
        />
      </SectionCard>
    </div>
  );
}
