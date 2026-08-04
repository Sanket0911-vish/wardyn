'use client';

import { motion } from "framer-motion";
import { Bell, CalendarDays, AlertTriangle, BellOff } from "lucide-react";
import { Shield, AlertOctagon, UserPlus, Settings, CheckCircle } from "lucide-react";

const stats = [
  { title: "Unread", value: "5", icon: Bell, color: "var(--danger)", bg: "var(--danger-subtle)" },
  { title: "This Week", value: "42", icon: CalendarDays, color: "var(--info)", bg: "var(--info-subtle)" },
  { title: "Critical", value: "3", icon: AlertTriangle, color: "var(--danger)", bg: "var(--danger-subtle)" },
  { title: "Muted", value: "2", icon: BellOff, color: "var(--text-dim)", bg: "color-mix(in srgb, var(--text-dim) 8%, transparent)" },
];

const notifications = [
  { icon: AlertOctagon, title: "Critical Vulnerability Detected", description: "CVE-2026-1234 affects OpenSSL 3.1.x. Immediate patching recommended.", time: "2m ago", unread: true, color: "var(--danger)", bg: "color-mix(in srgb, var(--danger) 8%, transparent)" },
  { icon: Shield, title: "Firewall Rule Updated", description: "Automatic rule deployed to block IPs from threat intelligence feed.", time: "15m ago", unread: true, color: "var(--info)", bg: "color-mix(in srgb, var(--info) 8%, transparent)" },
  { icon: UserPlus, title: "New Team Member Added", description: "Priya Singh has been added to the Compliance team.", time: "1h ago", unread: true, color: "var(--success)", bg: "color-mix(in srgb, var(--success) 8%, transparent)" },
  { icon: CheckCircle, title: "Scan Completed", description: "Payment Gateway project scan finished. 2 findings require attention.", time: "3h ago", unread: false, color: "var(--success)", bg: "color-mix(in srgb, var(--success) 8%, transparent)" },
  { icon: Settings, title: "API Key Rotated", description: "Production API key was rotated successfully. Update your integrations.", time: "5h ago", unread: false, color: "var(--purple)", bg: "color-mix(in srgb, var(--purple) 8%, transparent)" },
  { icon: AlertTriangle, title: "Rate Limit Warning", description: "API requests approaching 80% of your plan limit.", time: "8h ago", unread: false, color: "var(--warning)", bg: "color-mix(in srgb, var(--warning) 8%, transparent)" },
];

export default function NotificationsPage() {
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-[20px] font-bold" style={{ color: "var(--text-primary)" }}>Notifications</h1>
        <p className="text-[13px] mt-0.5" style={{ color: "var(--text-muted)" }}>Stay informed about security events</p>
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

      <motion.div
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.2 }}
        className="card"
      >
        <div className="px-5 py-3.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
          <h3 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>Recent Notifications</h3>
        </div>
        <div>
          {notifications.map((n, i) => (
            <div key={i} style={{ padding: "14px 20px", borderBottom: i < notifications.length - 1 ? "1px solid var(--border-subtle)" : "none", display: "flex", gap: 12, alignItems: "flex-start", background: n.unread ? "var(--bg-body)" : "transparent" }}>
              <div style={{ width: 32, height: 32, borderRadius: 8, background: n.bg, display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0, marginTop: 2 }}>
                <n.icon className="w-4 h-4" style={{ color: n.color }} />
              </div>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div className="flex items-center gap-2">
                  <p style={{ fontSize: 13, fontWeight: 500, color: "var(--text-primary)" }}>{n.title}</p>
                  {n.unread && <div style={{ width: 6, height: 6, borderRadius: 9999, background: "var(--info)", flexShrink: 0 }} />}
                </div>
                <p style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2, lineHeight: 1.4 }}>{n.description}</p>
                <p style={{ fontSize: 11, color: "var(--text-dim)", marginTop: 4 }}>{n.time}</p>
              </div>
            </div>
          ))}
        </div>
      </motion.div>
    </div>
  );
}
