"use client";

import { motion } from "framer-motion";
import { Shield, Lock, Eye, Trash2, CheckCircle } from "lucide-react";

const EASE = [0.22, 1, 0.36, 1] as const;

interface SecurityStatusProps {
  dataRetentionDays?: number;
}

export function SecurityStatus({ dataRetentionDays = 30 }: SecurityStatusProps) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, ease: EASE }}
      className="rounded-2xl p-5 sm:p-6 mb-6"
      style={{
        background: "linear-gradient(135deg, var(--success-subtle) 0%, var(--cyan-subtle) 100%)",
        border: "1px solid var(--success-strong)",
      }}
    >
      <div className="flex items-center gap-2 mb-4">
        <Shield className="w-4 h-4" style={{ color: "var(--success)" }} />
        <span className="text-[12px] font-semibold" style={{ color: "var(--success)" }}>
          Security Status
        </span>
        <span
          className="ml-auto px-2 py-0.5 rounded-full text-[10px] font-bold"
          style={{ background: "var(--success-strong)", color: "var(--success)" }}
        >
          HEALTHY
        </span>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {[
          { icon: Lock, label: "Encryption", value: "AES-256", color: "var(--success)" },
          { icon: Eye, label: "AI Privacy", value: "Sanitized", color: "var(--purple)" },
          {
            icon: Trash2,
            label: "Auto-Delete",
            value: `${dataRetentionDays}d`,
            color: "var(--warning)",
          },
          { icon: CheckCircle, label: "Audit Log", value: "Active", color: "var(--info)" },
        ].map((item) => {
          const Icon = item.icon;
          return (
            <div
              key={item.label}
              className="flex items-center gap-2 px-3 py-2 rounded-lg"
              style={{ background: "var(--bg-card)", border: "1px solid var(--border)" }}
            >
              <Icon className="w-3.5 h-3.5" style={{ color: item.color }} />
              <div>
                <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                  {item.label}
                </p>
                <p className="text-[11px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                  {item.value}
                </p>
              </div>
            </div>
          );
        })}
      </div>
    </motion.div>
  );
}
