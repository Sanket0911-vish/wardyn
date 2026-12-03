"use client";

import { motion } from "framer-motion";

const EASE = [0.22, 1, 0.36, 1] as const;

function SkeletonPulse({
  className = "",
  style = {},
}: {
  className?: string;
  style?: React.CSSProperties;
}) {
  return <div className={`skeleton ${className}`} style={style} />;
}

export function DashboardSkeleton() {
  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      transition={{ duration: 0.3, ease: EASE }}
      className="space-y-5"
    >
      {/* Header skeleton */}
      <div className="flex items-center justify-between">
        <div className="space-y-2">
          <SkeletonPulse style={{ width: 280, height: 28, borderRadius: "var(--radius)" }} />
          <SkeletonPulse style={{ width: 200, height: 16, borderRadius: "var(--radius)" }} />
        </div>
        <div className="flex items-center gap-2">
          <SkeletonPulse style={{ width: 100, height: 32, borderRadius: "var(--radius)" }} />
        </div>
      </div>

      {/* Stat cards skeleton */}
      <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-3">
        {Array.from({ length: 8 }).map((_, i) => (
          <div key={i} className="card" style={{ padding: "16px 20px" }}>
            <div className="flex items-start justify-between mb-3">
              <SkeletonPulse style={{ width: 36, height: 36, borderRadius: "var(--radius)" }} />
              <SkeletonPulse style={{ width: 40, height: 20, borderRadius: "var(--radius-sm)" }} />
            </div>
            <SkeletonPulse
              style={{ width: 70, height: 12, borderRadius: "var(--radius-sm)", marginBottom: 8 }}
            />
            <SkeletonPulse style={{ width: 50, height: 28, borderRadius: "var(--radius-sm)" }} />
          </div>
        ))}
      </div>

      {/* Charts skeleton */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        <div className="card lg:col-span-2" style={{ padding: 0 }}>
          <div className="px-5 py-3.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
            <SkeletonPulse style={{ width: 120, height: 16, borderRadius: "var(--radius-sm)" }} />
          </div>
          <div className="p-5">
            <SkeletonPulse style={{ width: "100%", height: 240, borderRadius: "var(--radius)" }} />
          </div>
        </div>
        <div className="card" style={{ padding: 0 }}>
          <div className="px-5 py-3.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
            <SkeletonPulse style={{ width: 100, height: 16, borderRadius: "var(--radius-sm)" }} />
          </div>
          <div className="p-5 space-y-3">
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="space-y-1.5">
                <div className="flex justify-between">
                  <SkeletonPulse
                    style={{ width: 60, height: 14, borderRadius: "var(--radius-sm)" }}
                  />
                  <SkeletonPulse
                    style={{ width: 30, height: 14, borderRadius: "var(--radius-sm)" }}
                  />
                </div>
                <SkeletonPulse
                  style={{ width: "100%", height: 8, borderRadius: "var(--radius-full)" }}
                />
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Bottom section skeleton */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        {Array.from({ length: 2 }).map((_, i) => (
          <div key={i} className="card" style={{ padding: 0 }}>
            <div className="px-5 py-3.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
              <SkeletonPulse style={{ width: 140, height: 16, borderRadius: "var(--radius-sm)" }} />
            </div>
            <div className="p-5 space-y-2">
              {Array.from({ length: 5 }).map((_, j) => (
                <div key={j} className="flex items-center gap-3">
                  <SkeletonPulse style={{ width: 6, height: 6, borderRadius: "50%" }} />
                  <SkeletonPulse
                    style={{ width: "60%", height: 14, borderRadius: "var(--radius-sm)" }}
                  />
                  <SkeletonPulse
                    style={{ width: 50, height: 20, borderRadius: "var(--radius-sm)" }}
                  />
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </motion.div>
  );
}

export function StatCardSkeleton() {
  return (
    <div className="card" style={{ padding: "16px 20px" }}>
      <div className="flex items-start justify-between mb-3">
        <SkeletonPulse style={{ width: 36, height: 36, borderRadius: "var(--radius)" }} />
        <SkeletonPulse style={{ width: 40, height: 20, borderRadius: "var(--radius-sm)" }} />
      </div>
      <SkeletonPulse
        style={{ width: 70, height: 12, borderRadius: "var(--radius-sm)", marginBottom: 8 }}
      />
      <SkeletonPulse style={{ width: 50, height: 28, borderRadius: "var(--radius-sm)" }} />
    </div>
  );
}

export function TableSkeleton({ rows = 5, columns = 4 }: { rows?: number; columns?: number }) {
  return (
    <div className="card" style={{ padding: 0 }}>
      <div className="px-4 py-3" style={{ borderBottom: "1px solid var(--border)" }}>
        <SkeletonPulse style={{ width: 200, height: 32, borderRadius: "var(--radius)" }} />
      </div>
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr>
              {Array.from({ length: columns }).map((_, i) => (
                <th key={i}>
                  <SkeletonPulse
                    style={{ width: 80, height: 14, borderRadius: "var(--radius-sm)" }}
                  />
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {Array.from({ length: rows }).map((_, i) => (
              <tr key={i}>
                {Array.from({ length: columns }).map((_, j) => (
                  <td key={j}>
                    <SkeletonPulse
                      style={{
                        width: `${60 + Math.random() * 30}%`,
                        height: 14,
                        borderRadius: "var(--radius-sm)",
                      }}
                    />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
