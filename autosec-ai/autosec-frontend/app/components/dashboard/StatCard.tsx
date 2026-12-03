"use client";

import { useEffect, useRef, useState } from "react";
import { type LucideIcon, TrendingUp, TrendingDown, Minus } from "lucide-react";
import { motion, useInView } from "framer-motion";

interface StatCardProps {
  title: string;
  value: string | number;
  change?: number;
  icon: LucideIcon;
  iconColor: string;
  iconBg: string;
  subtitle?: string;
  delay?: number;
}

function AnimatedNumber({ value, duration = 1 }: { value: string | number; duration?: number }) {
  const [displayValue, setDisplayValue] = useState<string | number>(0);
  const ref = useRef<HTMLSpanElement>(null);
  const isInView = useInView(ref, { once: true, margin: "-50px" });
  const numericValue =
    typeof value === "string" ? parseFloat(value.replace(/[^0-9.-]/g, "")) : value;
  const suffix = typeof value === "string" ? value.replace(/[0-9.-]/g, "") : "";
  const isDecimal = typeof value === "string" && value.includes(".");

  useEffect(() => {
    if (!isInView || isNaN(numericValue)) {
      setDisplayValue(value);
      return;
    }

    const startTime = performance.now();
    const animate = (currentTime: number) => {
      const elapsed = (currentTime - startTime) / (duration * 1000);
      const progress = Math.min(elapsed, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      const current = numericValue * eased;

      if (isDecimal) {
        setDisplayValue(current.toFixed(1) + suffix);
      } else {
        setDisplayValue(Math.round(current) + suffix);
      }

      if (progress < 1) {
        requestAnimationFrame(animate);
      }
    };

    requestAnimationFrame(animate);
  }, [isInView, numericValue, suffix, isDecimal, duration, value]);

  return <span ref={ref}>{displayValue}</span>;
}

export function StatCard({
  title,
  value,
  change,
  icon: Icon,
  iconColor,
  iconBg,
  subtitle,
  delay = 0,
}: StatCardProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1], delay }}
      className="stat-card"
    >
      <div className="flex items-start justify-between mb-3">
        <div
          className="w-9 h-9 rounded-lg flex items-center justify-center"
          style={{ background: iconBg }}
        >
          <Icon className="w-4.5 h-4.5" style={{ color: iconColor }} />
        </div>
        {change !== undefined && (
          <div
            className="flex items-center gap-0.5 text-[11px] font-semibold px-1.5 py-0.5 rounded"
            style={{
              background:
                change > 0
                  ? "var(--success-subtle)"
                  : change < 0
                    ? "var(--danger-subtle)"
                    : "var(--bg-inset)",
              color:
                change > 0 ? "var(--success)" : change < 0 ? "var(--danger)" : "var(--text-dim)",
            }}
          >
            {change > 0 ? (
              <TrendingUp className="w-3 h-3" />
            ) : change < 0 ? (
              <TrendingDown className="w-3 h-3" />
            ) : (
              <Minus className="w-3 h-3" />
            )}
            {change > 0 ? "+" : ""}
            {change}%
          </div>
        )}
      </div>
      <p
        className="text-[11px] font-medium uppercase tracking-wider mb-1"
        style={{ color: "var(--text-dim)" }}
      >
        {title}
      </p>
      <p
        className="text-[22px] font-bold"
        style={{ color: "var(--text-primary)", letterSpacing: "-0.03em", lineHeight: 1.1 }}
      >
        <AnimatedNumber value={value} />
      </p>
      {subtitle && (
        <p className="text-[11px] mt-1" style={{ color: "var(--text-muted)" }}>
          {subtitle}
        </p>
      )}
    </motion.div>
  );
}
