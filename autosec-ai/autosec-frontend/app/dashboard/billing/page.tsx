"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { RefreshCw } from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import {
  ErrorState,
  InlineNotice,
  LoadingState,
  PageHeader,
  SectionCard,
} from "@/app/components/dashboard/ui";
import { fetchPlans, fetchUsage, type PlansResponse, type UsageResponse } from "@/lib/vapt-data";

function priceLabel(cents: number) {
  if (cents === 0) return "Free";
  return `$${(cents / 100).toFixed(0)}/mo`;
}

export default function BillingPage() {
  const { user } = useAuth();
  const [usage, setUsage] = useState<UsageResponse | null>(null);
  const [plans, setPlans] = useState<PlansResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [usageError, setUsageError] = useState("");
  const [plansError, setPlansError] = useState("");

  const load = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setUsageError("");
    setPlansError("");
    const results = await Promise.allSettled([fetchUsage(user), fetchPlans(user)]);
    const usageResult = results[0];
    const plansResult = results[1];
    if (usageResult.status === "fulfilled") setUsage(usageResult.value);
    else
      setUsageError(
        usageResult.reason instanceof Error ? usageResult.reason.message : "Unable to load usage",
      );
    if (plansResult.status === "fulfilled") setPlans(plansResult.value);
    else
      setPlansError(
        plansResult.reason instanceof Error ? plansResult.reason.message : "Unable to load plans",
      );
    setLoading(false);
  }, [user]);

  useEffect(() => {
    void load();
  }, [load]);

  const currentPlan = plans?.[usage?.plan ?? ""];

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Workspace"
        title="Billing"
        description="Plan and usage data come from the backend account record. Invoices and payment methods are not exposed by the current API."
        actions={
          <button
            onClick={() => void load()}
            disabled={loading}
            className="btn btn-secondary btn-sm"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        }
      />

      <InlineNotice tone="info" title="Plan data, no billing actions">
        This page shows authoritative plan and usage values from{" "}
        <span className="app-mono">/api/me/usage</span>
        and <span className="app-mono">/api/plans</span>. It does not generate invoices, payment
        methods, or upgrade actions.
      </InlineNotice>

      {usageError && (
        <InlineNotice tone="danger" title="Usage unavailable">
          {usageError}
        </InlineNotice>
      )}
      {plansError && (
        <InlineNotice tone="warning" title="Plan catalog unavailable">
          {plansError}
        </InlineNotice>
      )}

      <SectionCard
        title="Current plan"
        subtitle="Read from /api/me/usage"
        bodyClassName={loading || usageError ? "p-0" : "p-5"}
      >
        {loading ? (
          <LoadingState label="Loading plan and usage" compact />
        ) : usageError || !usage ? (
          <ErrorState
            message={usageError || "No usage record was returned"}
            onRetry={() => void load()}
          />
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <p className="text-[16px] font-semibold" style={{ color: "var(--text-primary)" }}>
                  {usage.plan_display ?? usage.plan}
                </p>
                <p className="mt-1 text-[11px]" style={{ color: "var(--text-dim)" }}>
                  {currentPlan
                    ? priceLabel(currentPlan.price_per_month_cents)
                    : "Price not published"}
                </p>
              </div>
              <span
                className="chip"
                style={{ background: "var(--primary-subtle)", color: "var(--primary)" }}
              >
                {usage.subscription_enabled ? "Subscription enforced" : "Development mode"}
              </span>
            </div>
            <div className="grid gap-3 sm:grid-cols-3" style={{ color: "var(--text-secondary)" }}>
              <div
                className="rounded-xl p-4"
                style={{ background: "var(--bg-inset)", border: "1px solid var(--border)" }}
              >
                <p
                  className="text-[10px] uppercase tracking-wider"
                  style={{ color: "var(--text-dim)" }}
                >
                  Scans used
                </p>
                <p className="mt-1 text-[16px] font-semibold">{usage.scans_used}</p>
              </div>
              <div
                className="rounded-xl p-4"
                style={{ background: "var(--bg-inset)", border: "1px solid var(--border)" }}
              >
                <p
                  className="text-[10px] uppercase tracking-wider"
                  style={{ color: "var(--text-dim)" }}
                >
                  Monthly limit
                </p>
                <p className="mt-1 text-[16px] font-semibold">
                  {usage.scans_limit === null ? "Unlimited" : usage.scans_limit}
                </p>
              </div>
              <div
                className="rounded-xl p-4"
                style={{ background: "var(--bg-inset)", border: "1px solid var(--border)" }}
              >
                <p
                  className="text-[10px] uppercase tracking-wider"
                  style={{ color: "var(--text-dim)" }}
                >
                  Page limit
                </p>
                <p className="mt-1 text-[16px] font-semibold">
                  {currentPlan ? currentPlan.max_pages_per_scan : "Not published"}
                </p>
              </div>
            </div>
            {usage.features && usage.features.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {usage.features.map((feature) => (
                  <span
                    key={feature}
                    className="chip"
                    style={{ background: "var(--bg-inset)", color: "var(--text-muted)" }}
                  >
                    {feature}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </SectionCard>

      <SectionCard title="Available plans" subtitle="Read from /api/plans" bodyClassName="p-0">
        {loading ? (
          <LoadingState label="Loading plans" compact />
        ) : plansError || !plans ? (
          <ErrorState
            message={plansError || "No plans were returned"}
            onRetry={() => void load()}
          />
        ) : (
          <div className="divide-y" style={{ borderColor: "var(--border)" }}>
            {Object.values(plans).map((plan) => (
              <div key={plan.name} className="px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <p
                      className="text-[13px] font-semibold"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {plan.display_name}
                    </p>
                    <p className="mt-0.5 text-[11px]" style={{ color: "var(--text-dim)" }}>
                      {priceLabel(plan.price_per_month_cents)} · {plan.scans_per_month} scans/mo ·
                      up to {plan.max_pages_per_scan} pages
                    </p>
                  </div>
                  <span
                    className="chip"
                    style={{ background: "var(--bg-inset)", color: "var(--text-muted)" }}
                  >
                    {plan.allowed_policies.join(", ")}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>
        Need assessment history?{" "}
        <Link href="/dashboard/scans" className="underline">
          Open scans
        </Link>
        .
      </p>
    </div>
  );
}
