'use client';

import { type LucideIcon } from "lucide-react";
import { motion } from "framer-motion";

interface EmptyStateProps {
  icon: LucideIcon;
  title: string;
  description: string;
  action?: {
    label: string;
    href?: string;
    onClick?: () => void;
  };
  iconColor?: string;
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
  iconColor = "var(--text-dim)",
}: EmptyStateProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
      className="flex flex-col items-center justify-center py-12 px-4 text-center"
    >
      <div
        className="w-16 h-16 rounded-2xl flex items-center justify-center mb-4"
        style={{
          background: `color-mix(in srgb, ${iconColor} 6%, transparent)`,
          border: `1px solid color-mix(in srgb, ${iconColor} 12%, transparent)`,
        }}
      >
        <Icon className="w-7 h-7" style={{ color: iconColor }} />
      </div>

      <h3
        className="text-[15px] font-semibold mb-1.5"
        style={{ color: "var(--text-primary)" }}
      >
        {title}
      </h3>
      <p
        className="text-[13px] max-w-[320px] mb-5"
        style={{ color: "var(--text-muted)" }}
      >
        {description}
      </p>

      {action && (
        action.href ? (
          <a
            href={action.href}
            className="btn btn-primary btn-sm"
          >
            {action.label}
          </a>
        ) : (
          <button
            onClick={action.onClick}
            className="btn btn-primary btn-sm"
          >
            {action.label}
          </button>
        )
      )}
    </motion.div>
  );
}
