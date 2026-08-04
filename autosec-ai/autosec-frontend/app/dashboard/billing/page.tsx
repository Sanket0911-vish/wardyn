'use client';

import { motion } from "framer-motion";
import { CreditCard, DollarSign, Activity, HardDrive } from "lucide-react";

const stats = [
  { title: "Plan", value: "Pro", icon: CreditCard, color: "var(--info)", bg: "var(--info-subtle)" },
  { title: "Monthly", value: "$99", icon: DollarSign, color: "var(--success)", bg: "var(--success-subtle)" },
  { title: "API Usage", value: "67%", icon: Activity, color: "var(--warning)", bg: "var(--warning-subtle)" },
  { title: "Storage", value: "2.4GB", icon: HardDrive, color: "var(--purple)", bg: "var(--purple-subtle)" },
];

const usageBreakdown = [
  { label: "API Requests", used: "67,000", limit: "100,000", percent: 67 },
  { label: "Scans", used: "234", limit: "500", percent: 47 },
  { label: "Agents", used: "12", limit: "20", percent: 60 },
  { label: "Storage", used: "2.4GB", limit: "10GB", percent: 24 },
];

export default function BillingPage() {
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-[20px] font-bold" style={{ color: "var(--text-primary)" }}>Billing</h1>
        <p className="text-[13px] mt-0.5" style={{ color: "var(--text-muted)" }}>Manage your subscription and usage</p>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {stats.map((s, i) => (
          <motion.div
            key={s.title}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: i * 0.05 }}
            className="stat-card"
          >
            <div className="flex items-center gap-2 mb-2">
              <div className="w-8 h-8 rounded-lg flex items-center justify-center" style={{ background: s.bg }}>
                <s.icon className="w-4 h-4" style={{ color: s.color }} />
              </div>
            </div>
            <p className="text-[10px] font-medium uppercase tracking-wider" style={{ color: "var(--text-dim)" }}>{s.title}</p>
            <p className="text-[20px] font-bold mt-0.5" style={{ color: "var(--text-primary)", letterSpacing: "-0.03em" }}>{s.value}</p>
          </motion.div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <motion.div
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.15 }}
          className="card"
        >
          <div className="px-5 py-3.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
            <h3 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>Current Plan</h3>
          </div>
          <div className="p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <p style={{ fontSize: 20, fontWeight: 700, color: "var(--text-primary)" }}>Pro Plan</p>
                <p style={{ fontSize: 13, color: "var(--text-muted)", marginTop: 2 }}>Billed monthly</p>
              </div>
              <div style={{ padding: "6px 14px", borderRadius: 9999, background: "var(--primary-subtle)", color: "var(--info)", fontSize: 12, fontWeight: 600 }}>Active</div>
            </div>
            <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 16 }}>
              <div className="flex justify-between mb-2">
                <span style={{ fontSize: 13, color: "var(--text-muted)" }}>Next billing date</span>
                <span style={{ fontSize: 13, color: "var(--text-primary)", fontWeight: 500 }}>Aug 23, 2026</span>
              </div>
              <div className="flex justify-between mb-2">
                <span style={{ fontSize: 13, color: "var(--text-muted)" }}>Payment method</span>
                <span style={{ fontSize: 13, color: "var(--text-primary)", fontWeight: 500 }}>Visa ****4242</span>
              </div>
              <div className="flex justify-between">
                <span style={{ fontSize: 13, color: "var(--text-muted)" }}>Amount</span>
                <span style={{ fontSize: 13, color: "var(--text-primary)", fontWeight: 700 }}>$99/mo</span>
              </div>
            </div>
          </div>
        </motion.div>

        <motion.div
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.25 }}
          className="card"
        >
          <div className="px-5 py-3.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
            <h3 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>Usage Breakdown</h3>
          </div>
          <div className="p-5 space-y-4">
            {usageBreakdown.map((item, i) => (
              <div key={i}>
                <div className="flex justify-between mb-1.5">
                  <span style={{ fontSize: 13, color: "var(--text-secondary)" }}>{item.label}</span>
                  <span style={{ fontSize: 12, color: "var(--text-dim)" }}>{item.used} / {item.limit}</span>
                </div>
                <div style={{ width: "100%", height: 6, borderRadius: 3, background: "var(--border)", overflow: "hidden" }}>
                  <div style={{ width: `${item.percent}%`, height: "100%", borderRadius: 3, background: item.percent > 80 ? "var(--danger)" : item.percent > 60 ? "var(--warning)" : "var(--success)" }} />
                </div>
              </div>
            ))}
          </div>
        </motion.div>
      </div>
    </div>
  );
}
