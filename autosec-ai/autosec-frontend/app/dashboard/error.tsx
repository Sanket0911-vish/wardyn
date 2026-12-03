"use client";

import { AlertTriangle, RotateCcw } from "lucide-react";
import Link from "next/link";

export default function DashboardError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="app-panel flex min-h-[520px] flex-col items-center justify-center px-6 py-16 text-center">
      <div
        className="mb-4 grid h-14 w-14 place-items-center rounded-2xl"
        style={{ background: "var(--danger-subtle)", border: "1px solid var(--danger-glow)" }}
      >
        <AlertTriangle className="w-6 h-6" style={{ color: "var(--danger)" }} />
      </div>
      <p className="app-kicker">Unexpected view error</p>
      <h2 className="mt-2 text-[18px] font-semibold" style={{ color: "var(--text-primary)" }}>
        This view could not be rendered
      </h2>
      <p className="mt-2 max-w-md text-[12px]" style={{ color: "var(--text-muted)" }}>
        {error.message || "An unexpected error occurred while rendering the dashboard."}
      </p>
      {error.digest && (
        <p
          className="app-mono mt-3 rounded-lg px-3 py-1.5 text-[10px]"
          style={{ background: "var(--bg-inset)", color: "var(--text-dim)" }}
        >
          ref: {error.digest}
        </p>
      )}
      <div className="mt-6 flex flex-wrap items-center justify-center gap-2">
        <button onClick={() => reset()} className="btn btn-primary btn-sm">
          <RotateCcw className="w-3.5 h-3.5" /> Try again
        </button>
        <Link href="/dashboard" className="btn btn-secondary btn-sm">
          Back to overview
        </Link>
      </div>
    </div>
  );
}
