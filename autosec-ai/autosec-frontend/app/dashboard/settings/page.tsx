"use client";

import { useCallback, useEffect, useState } from "react";
import {
  BellOff,
  CreditCard,
  KeyRound,
  LogOut,
  Monitor,
  Palette,
  ShieldCheck,
  Users,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import { useTheme } from "@/contexts/theme-context";
import { InlineNotice, PageHeader, SectionCard } from "@/app/components/dashboard/ui";
import { fetchUsage, type UsageResponse } from "@/lib/vapt-data";

const THEMES = [
  { value: "light" as const, label: "Light" },
  { value: "dark" as const, label: "Dark" },
  { value: "system" as const, label: "System" },
];

const UNAVAILABLE = [
  {
    icon: KeyRound,
    title: "Password and MFA",
    detail: "Managed by your identity provider. Wardyn has no credential or MFA mutation endpoint.",
  },
  {
    icon: Users,
    title: "Team and roles",
    detail: "The backend does not expose workspace members, invitations, or role assignments.",
  },
  {
    icon: BellOff,
    title: "Notifications",
    detail: "No notification feed, delivery channel, or preference endpoint is available.",
  },
  {
    icon: CreditCard,
    title: "Invoices and payment methods",
    detail:
      "Plan and usage are available, but the API does not expose invoices or payment methods.",
  },
  {
    icon: ShieldCheck,
    title: "Security policies",
    detail:
      "IP allowlists, session policies, and audit settings are not exposed by the current API.",
  },
];

export default function SettingsPage() {
  const { user, logout } = useAuth();
  const { theme, resolved, setTheme } = useTheme();
  const [usage, setUsage] = useState<UsageResponse | null>(null);
  const [usageError, setUsageError] = useState("");
  const [usageLoading, setUsageLoading] = useState(true);

  const loadUsage = useCallback(async () => {
    if (!user) return;
    setUsageLoading(true);
    setUsageError("");
    try {
      setUsage(await fetchUsage(user));
    } catch (err) {
      setUsageError(err instanceof Error ? err.message : "Unable to load usage");
    } finally {
      setUsageLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void loadUsage();
  }, [loadUsage]);

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Workspace"
        title="Settings"
        description="Local interface preferences and an honest map of settings backed by the current API."
        actions={
          <button onClick={() => void logout()} className="btn btn-secondary btn-sm">
            <LogOut className="w-3.5 h-3.5" /> Sign out
          </button>
        }
      />

      <InlineNotice tone="info" title="No phantom controls">
        Only preferences that are genuinely persisted in this browser are shown as editable.
        Unsupported settings are listed without fake toggles or saved-state indicators.
      </InlineNotice>

      <SectionCard title="Appearance" subtitle="Stored locally on this device" bodyClassName="p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <span
              className="grid h-10 w-10 place-items-center rounded-xl"
              style={{ background: "var(--primary-subtle)" }}
            >
              <Palette className="w-5 h-5" style={{ color: "var(--primary)" }} />
            </span>
            <div>
              <p className="text-[13px] font-medium" style={{ color: "var(--text-primary)" }}>
                Interface theme
              </p>
              <p className="mt-0.5 text-[11px]" style={{ color: "var(--text-dim)" }}>
                Selected: {THEMES.find((item) => item.value === theme)?.label} · Resolved:{" "}
                {resolved}
              </p>
            </div>
          </div>
          <div
            className="flex gap-1 rounded-xl p-1"
            style={{ background: "var(--bg-inset)", border: "1px solid var(--border)" }}
          >
            {THEMES.map((item) => (
              <button
                key={item.value}
                onClick={() => setTheme(item.value)}
                className="rounded-lg px-3 py-1.5 text-[11px] font-medium"
                style={{
                  background: theme === item.value ? "var(--bg-elevated)" : "transparent",
                  color: theme === item.value ? "var(--primary)" : "var(--text-muted)",
                  border: `1px solid ${theme === item.value ? "var(--primary-glow)" : "transparent"}`,
                }}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
      </SectionCard>

      <SectionCard title="Plan and usage" subtitle="Read from /api/me/usage" bodyClassName="p-5">
        {usageLoading ? (
          <p className="text-[12px]" style={{ color: "var(--text-muted)" }}>
            Loading plan and usage…
          </p>
        ) : usageError || !usage ? (
          <p className="text-[12px]" style={{ color: "var(--danger)" }}>
            {usageError || "No usage record was returned"}
          </p>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <p className="text-[13px] font-medium" style={{ color: "var(--text-primary)" }}>
                {usage.plan_display ?? usage.plan}
              </p>
              <p className="mt-0.5 text-[11px]" style={{ color: "var(--text-dim)" }}>
                {usage.scans_used} of {usage.scans_limit === null ? "unlimited" : usage.scans_limit}{" "}
                scans used this month ·{" "}
                {usage.subscription_enabled ? "subscription enforced" : "development mode"}
              </p>
            </div>
            <button onClick={() => void loadUsage()} className="btn btn-secondary btn-sm">
              Refresh
            </button>
          </div>
        )}
      </SectionCard>

      <SectionCard title="Session" subtitle="Current authenticated identity" bodyClassName="p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <span
              className="grid h-10 w-10 place-items-center rounded-xl"
              style={{ background: "var(--success-subtle)" }}
            >
              <ShieldCheck className="w-5 h-5" style={{ color: "var(--success)" }} />
            </span>
            <div>
              <p className="text-[13px] font-medium" style={{ color: "var(--text-primary)" }}>
                {user?.email || "No authenticated user"}
              </p>
              <p className="mt-0.5 text-[11px]" style={{ color: "var(--text-dim)" }}>
                Backend-authoritative access · Firebase identity session
              </p>
            </div>
          </div>
          <button onClick={() => void logout()} className="btn btn-secondary btn-sm">
            <LogOut className="w-3.5 h-3.5" /> Sign out
          </button>
        </div>
      </SectionCard>

      <SectionCard
        title="Unsupported settings"
        subtitle="Backend capability gaps"
        bodyClassName="p-0"
      >
        <div className="divide-y" style={{ borderColor: "var(--border)" }}>
          {UNAVAILABLE.map((item) => {
            const Icon = item.icon;
            return (
              <div key={item.title} className="flex items-start gap-3 px-5 py-4">
                <span
                  className="grid h-8 w-8 shrink-0 place-items-center rounded-lg"
                  style={{ background: "var(--bg-inset)" }}
                >
                  <Icon className="w-4 h-4" style={{ color: "var(--text-dim)" }} />
                </span>
                <div>
                  <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>
                    {item.title}
                  </p>
                  <p className="mt-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
                    {item.detail}
                  </p>
                </div>
              </div>
            );
          })}
        </div>
      </SectionCard>

      <SectionCard title="Shortcuts" subtitle="Available now" bodyClassName="p-5">
        <div
          className="flex flex-wrap gap-x-8 gap-y-3 text-[11px]"
          style={{ color: "var(--text-muted)" }}
        >
          <span className="flex items-center gap-2">
            <Monitor className="w-3.5 h-3.5" style={{ color: "var(--primary)" }} />
            <kbd className="app-mono">Cmd/Ctrl + K</kbd> command palette
          </span>
          <span className="flex items-center gap-2">
            <Monitor className="w-3.5 h-3.5" style={{ color: "var(--primary)" }} />
            <kbd className="app-mono">Esc</kbd> close dialogs
          </span>
        </div>
      </SectionCard>
    </div>
  );
}
