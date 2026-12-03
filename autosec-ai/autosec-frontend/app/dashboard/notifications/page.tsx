"use client";

import { BellOff } from "lucide-react";
import Link from "next/link";
import { EmptyPanel, InlineNotice, PageHeader, SectionCard } from "@/app/components/dashboard/ui";

export default function NotificationsPage() {
  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Workspace"
        title="Notifications"
        description="Notification delivery is not part of the current platform API."
      />
      <InlineNotice tone="warning" title="Feature not available">
        Wardyn does not expose a notification feed, subscription, or unread-state endpoint. No
        notification items are synthesized here.
      </InlineNotice>
      <SectionCard
        title="Notification status"
        subtitle="Backend capability check"
        bodyClassName="p-0"
      >
        <EmptyPanel
          icon={BellOff}
          title="No notification service connected"
          description="Assessment progress and failures are available in scan detail views. This page will be replaced when a real notification endpoint exists."
          actionLabel="View scans"
          actionHref="/dashboard/scans"
        />
      </SectionCard>
      <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>
        Looking for recent activity?{" "}
        <Link href="/dashboard" className="underline">
          Open the overview
        </Link>
        .
      </p>
    </div>
  );
}
