"use client";

import type { LucideIcon } from "lucide-react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Info,
  Loader2,
  ShieldAlert,
  X,
} from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";
import { SEVERITIES, SEVERITY_META, type SeveritySummary, statusMeta } from "@/lib/vapt-data";

export function PageHeader({
  eyebrow,
  title,
  description,
  items = [],
  actions,
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  items?: string[];
  actions?: ReactNode;
}) {
  const crumbs = ["Workspace", ...items];
  return (
    <div className="space-y-3 sm:space-y-4">
      <nav
        aria-label="Breadcrumb"
        className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-[11px]"
        style={{ color: "var(--text-dim)" }}
      >
        {crumbs.map((crumb, index) => (
          <span key={`${crumb}-${index}`} className="flex items-center gap-1.5">
            {index > 0 && <ChevronRight className="h-3 w-3 opacity-60" aria-hidden="true" />}
            <span
              style={{ color: index === crumbs.length - 1 ? "var(--text-secondary)" : undefined }}
            >
              {crumb}
            </span>
          </span>
        ))}
      </nav>
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div className="min-w-0 max-w-3xl">
          {eyebrow && <p className="app-kicker mb-2.5">{eyebrow}</p>}
          <h1 className="text-[26px] font-semibold leading-[1.15] tracking-[-0.035em] text-[var(--text-primary)] sm:text-[32px]">
            {title}
          </h1>
          {description && (
            <p className="mt-3 max-w-2xl text-[13px] leading-6 text-[var(--text-muted)] sm:text-[14px]">
              {description}
            </p>
          )}
        </div>
        {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </div>
  );
}

export function SectionCard({
  title,
  subtitle,
  action,
  children,
  className = "",
  bodyClassName = "p-5",
}: {
  title?: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={`app-panel ${className}`}>
      {(title || action) && (
        <header className="flex flex-col gap-3 border-b border-[var(--border)] px-5 py-4 sm:flex-row sm:items-start sm:justify-between sm:px-6">
          <div className="min-w-0 space-y-1">
            {title && (
              <h2 className="text-[14px] font-semibold leading-6 text-[var(--text-primary)] sm:text-[15px]">
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="max-w-3xl text-[12px] leading-5 text-[var(--text-muted)]">{subtitle}</p>
            )}
          </div>
          {action && <div className="shrink-0 self-start">{action}</div>}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

export function StatusPill({ status, showDot = true }: { status: string; showDot?: boolean }) {
  const meta = statusMeta(status);
  return (
    <span
      className="chip"
      style={{
        background: meta.background,
        color: meta.color,
        border: `1px solid color-mix(in srgb, ${meta.color} 22%, transparent)`,
      }}
    >
      {showDot && <span className="w-1.5 h-1.5 rounded-full" style={{ background: meta.color }} />}
      {meta.label}
    </span>
  );
}

export function SeverityPill({ severity, count }: { severity: string; count?: number }) {
  const key = severity.toLowerCase() as keyof typeof SEVERITY_META;
  const meta = SEVERITY_META[key] ?? {
    label: severity || "Unknown",
    color: "#94a3b8",
    background: "var(--bg-inset)",
  };
  return (
    <span
      className="chip"
      style={{
        background: meta.background,
        color: meta.color,
        border: `1px solid color-mix(in srgb, ${meta.color} 22%, transparent)`,
      }}
    >
      {count !== undefined && <strong>{count}</strong>}
      <span>{meta.label}</span>
    </span>
  );
}

export function SeverityBar({
  summary,
  compact = false,
}: {
  summary: SeveritySummary;
  compact?: boolean;
}) {
  const total = SEVERITIES.reduce((sum, key) => sum + summary[key], 0);
  if (!total) {
    return (
      <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>
        No findings
      </span>
    );
  }
  return (
    <div className="w-full">
      {!compact && (
        <div className="mb-2 flex flex-wrap gap-1.5">
          {SEVERITIES.filter((key) => summary[key] > 0).map((key) => (
            <SeverityPill key={key} severity={key} count={summary[key]} />
          ))}
        </div>
      )}
      <div className="app-severity-track" aria-label={`${total} findings by severity`}>
        {SEVERITIES.map((key) => (
          <span
            key={key}
            className="app-severity-segment"
            style={{
              width: `${(summary[key] / total) * 100}%`,
              background: SEVERITY_META[key].color,
            }}
            title={`${SEVERITY_META[key].label}: ${summary[key]}`}
          />
        ))}
      </div>
    </div>
  );
}

export function ScoreGauge({ score, size = 116 }: { score: number; size?: number }) {
  const color =
    score >= 90
      ? "var(--success)"
      : score >= 75
        ? "var(--primary)"
        : score >= 60
          ? "var(--warning)"
          : score >= 40
            ? "var(--sev-high)"
            : "var(--danger)";
  return (
    <div
      className="app-ring relative grid place-items-center rounded-full"
      style={
        {
          width: size,
          height: size,
          "--ring-value": `${score}%`,
          "--ring-color": color,
        } as React.CSSProperties
      }
      role="img"
      aria-label={`Security score ${score} out of 100`}
    >
      <div
        className="grid h-[82%] w-[82%] place-items-center rounded-full"
        style={{ background: "var(--bg-card)" }}
      >
        <div className="text-center">
          <div className="text-[28px] font-semibold leading-none" style={{ color }}>
            {score}
          </div>
          <div
            className="mt-1 text-[9px] font-semibold uppercase tracking-[0.12em]"
            style={{ color: "var(--text-dim)" }}
          >
            Score
          </div>
        </div>
      </div>
    </div>
  );
}

export function InlineNotice({
  tone = "info",
  title,
  children,
  onClose,
}: {
  tone?: "info" | "warning" | "danger" | "success";
  title: string;
  children?: ReactNode;
  onClose?: () => void;
}) {
  const config = {
    info: { icon: Info, color: "var(--info)" },
    warning: { icon: AlertTriangle, color: "var(--warning)" },
    danger: { icon: ShieldAlert, color: "var(--danger)" },
    success: { icon: CheckCircle2, color: "var(--success)" },
  }[tone];
  const Icon = config.icon;
  return (
    <div
      className="flex items-start gap-3 rounded-xl px-4 py-3"
      style={{
        background: `color-mix(in srgb, ${config.color} 7%, transparent)`,
        border: `1px solid color-mix(in srgb, ${config.color} 20%, transparent)`,
      }}
    >
      <Icon className="mt-0.5 w-4 h-4 shrink-0" style={{ color: config.color }} />
      <div className="min-w-0 flex-1">
        <p className="text-[12px] font-semibold" style={{ color: "var(--text-primary)" }}>
          {title}
        </p>
        {children && (
          <div className="mt-1 text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
            {children}
          </div>
        )}
      </div>
      {onClose && (
        <button
          onClick={onClose}
          className="rounded p-0.5"
          style={{ color: "var(--text-dim)" }}
          aria-label="Dismiss notice"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      )}
    </div>
  );
}

export function EmptyPanel({
  icon: Icon,
  title,
  description,
  actionLabel,
  actionHref,
}: {
  icon: LucideIcon;
  title: string;
  description: string;
  actionLabel?: string;
  actionHref?: string;
}) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
      <div
        className="mb-4 grid h-14 w-14 place-items-center rounded-2xl"
        style={{ background: "var(--bg-inset)", border: "1px solid var(--border)" }}
      >
        <Icon className="w-6 h-6" style={{ color: "var(--text-dim)" }} />
      </div>
      <h3 className="text-[15px] font-semibold" style={{ color: "var(--text-primary)" }}>
        {title}
      </h3>
      <p className="mt-1.5 max-w-md text-[12px]" style={{ color: "var(--text-muted)" }}>
        {description}
      </p>
      {actionLabel && actionHref && (
        <Link href={actionHref} className="btn btn-primary btn-sm mt-5">
          {actionLabel}
        </Link>
      )}
    </div>
  );
}

export function LoadingState({
  label = "Loading",
  compact = false,
}: {
  label?: string;
  compact?: boolean;
}) {
  return (
    <div
      className={`flex items-center justify-center gap-2 ${compact ? "py-8" : "py-20"}`}
      style={{ color: "var(--text-dim)" }}
    >
      <Loader2 className="w-4 h-4 animate-spin" style={{ color: "var(--primary)" }} />
      <span className="text-[12px]">{label}</span>
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
      <AlertTriangle className="mb-3 w-7 h-7" style={{ color: "var(--danger)" }} />
      <p className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>
        Could not load this view
      </p>
      <p className="mt-1 max-w-md text-[12px]" style={{ color: "var(--text-muted)" }}>
        {message}
      </p>
      {onRetry && (
        <button onClick={onRetry} className="btn btn-secondary btn-sm mt-4">
          Retry
        </button>
      )}
    </div>
  );
}

export function Toast({
  message,
  tone = "success",
  onClose,
}: {
  message: string;
  tone?: "success" | "danger";
  onClose: () => void;
}) {
  const color = tone === "success" ? "var(--success)" : "var(--danger)";
  return (
    <div
      role="status"
      className="fixed bottom-5 right-5 z-[100] flex items-center gap-3 rounded-xl px-4 py-3 shadow-lg"
      style={{
        background: "var(--bg-elevated)",
        border: `1px solid color-mix(in srgb, ${color} 30%, var(--border))`,
        maxWidth: 360,
      }}
    >
      {tone === "success" ? (
        <CheckCircle2 className="w-4 h-4" style={{ color }} />
      ) : (
        <AlertTriangle className="w-4 h-4" style={{ color }} />
      )}
      <span className="text-[12px]" style={{ color: "var(--text-primary)" }}>
        {message}
      </span>
      <button
        onClick={onClose}
        className="ml-2"
        style={{ color: "var(--text-dim)" }}
        aria-label="Dismiss"
      >
        <X className="w-3.5 h-3.5" />
      </button>
    </div>
  );
}
