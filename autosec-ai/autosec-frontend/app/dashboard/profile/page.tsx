'use client';

import { useEffect, useState, useCallback, useMemo } from "react";
import { motion } from "framer-motion";
import {
  User, Mail, Shield, Calendar, LogOut, Edit3, Save, X,
  ScanSearch, AlertTriangle, CheckCircle, Clock, Loader2,
  CreditCard, HardDrive, Bell, Palette, Settings,
  Trash2, Download, Lock, Smartphone, Eye, EyeOff,
  Plus, ChevronRight, BarChart3, FileText, Phone, Globe,
  Camera, ShieldCheck, AlertCircle, Info, KeyRound,
  Laptop, Users, MapPin,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import Link from "next/link";

const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

/* ── Helpers ─────────────────────────────────── */
function timeAgo(iso: string) {
  const m = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (m < 1) return "Just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function scoreOf(s: any) {
  const p = (s.critical || 0) * 70 + (s.high || 0) * 30 + (s.medium || 0) * 8 + (s.low || 0) * 2;
  return Math.max(0, Math.min(100, 100 - p));
}

const SEV: Record<string, string> = {
  critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--primary)",
};

const STATUS: Record<string, { label: string; color: string }> = {
  completed: { label: "Completed", color: "var(--success)" },
  failed: { label: "Failed", color: "var(--danger)" },
  scanning: { label: "Scanning", color: "var(--primary)" },
  crawling: { label: "Crawling", color: "var(--info)" },
  analyzing: { label: "Analyzing", color: "var(--purple)" },
  queued: { label: "Queued", color: "var(--text-dim)" },
};

const fadeUp = { initial: { opacity: 0, y: 6 }, animate: { opacity: 1, y: 0 } };

/* ═══════════════════════════════════════════════ */
/*  MAIN PAGE                                     */
/* ═══════════════════════════════════════════════ */
export default function ProfilePage() {
  const { user, logout } = useAuth();
  const [scans, setScans] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [editing, setEditing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [form, setForm] = useState({ name: "", company: "", role: "", phone: "", timezone: "UTC", language: "English" });
  const [showDelete, setShowDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [showExport, setShowExport] = useState(false);
  const [prefTheme, setPrefTheme] = useState<"light" | "dark" | "system">("light");
  const [prefEmail, setPrefEmail] = useState(true);
  const [prefPush, setPrefPush] = useState(false);
  const [prefAutoReport, setPrefAutoReport] = useState(true);

  const fetchScans = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    try {
      const token = await user.getIdToken();
      const res = await fetch(`/api/scans`, { headers: { Authorization: `Bearer ${token}` }, credentials: "include" });
      if (res.ok) { const d = await res.json(); setScans(Array.isArray(d) ? d : d.scans ?? []); }
    } catch {} finally { setLoading(false); }
  }, [user]);

  useEffect(() => { fetchScans(); }, [fetchScans]);
  useEffect(() => { if (user) setForm((f) => ({ ...f, name: user.displayName || "" })); }, [user]);

  const saveProfile = useCallback(async () => {
    if (!user) return;
    setSaving(true);
    try {
      const token = await user.getIdToken();
      const res = await fetch("/api/auth/me", {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        credentials: "include",
        body: JSON.stringify({ name: form.name }),
      });
      if (res.ok) setEditing(false);
    } catch {} finally { setSaving(false); }
  }, [user, form.name]);

  const deleteAccount = useCallback(async () => {
    if (!user) return;
    setDeleting(true);
    try {
      const token = await user.getIdToken();
      await fetch("/api/auth/me", {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
        credentials: "include",
      });
      logout();
    } catch {} finally { setDeleting(false); setShowDelete(false); }
  }, [user, logout]);

  const meta = (user as any).metadata;
  const joinDate = meta?.creationTime ? new Date(meta.creationTime).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" }) : "—";
  const lastLogin = meta?.lastSignInTime ? new Date(meta.lastSignInTime) : null;

  const stats = useMemo(() => {
    const done = scans.filter((s) => s.status === "completed");
    const avgScore = done.length ? Math.round(done.reduce((a, s) => a + scoreOf(s.severity_summary || {}), 0) / done.length) : 0;
    const last = scans.length ? scans.reduce((a, s) => new Date(s.scan_start) > new Date(a.scan_start) ? s : a) : null;
    return { total: scans.length, completed: done.length, avgScore, lastScan: last, reports: done.length };
  }, [scans]);

  if (!user) return null;
  const initials = (user.displayName?.[0] ?? user.email?.[0] ?? "A").toUpperCase();

  return (
    <div className="mx-auto" style={{ maxWidth: 1400 }}>
      <div className="space-y-5">

        {/* ════════════════════════════════════════════ HEADER ═══ */}
        <motion.div {...fadeUp} className="card p-5 sm:p-6">
          <div className="flex flex-col sm:flex-row gap-5 sm:gap-6 items-start">
            {/* Avatar — 20-25% */}
            <div className="shrink-0 relative group">
              {user.photoURL ? (
                <img src={user.photoURL} alt="" className="w-20 h-20 sm:w-[88px] sm:h-[88px] rounded-full object-cover" />
              ) : (
                <div
                  className="w-20 h-20 sm:w-[88px] sm:h-[88px] rounded-full flex items-center justify-center text-[24px] font-bold text-white"
                  style={{ background: "linear-gradient(135deg, var(--primary), var(--purple))" }}
                >
                  {initials}
                </div>
              )}
              <button className="absolute inset-0 rounded-full flex items-center justify-center bg-black/40 opacity-0 group-hover:opacity-100 transition-opacity" title="Change avatar">
                <Camera className="w-5 h-5 text-white" />
              </button>
              <span className="absolute bottom-0 right-0 w-5 h-5 rounded-full flex items-center justify-center ring-2 ring-white" style={{ background: "var(--success)" }}>
                <CheckCircle className="w-3 h-3 text-white" />
              </span>
            </div>

            {/* Info + Actions — 75-80% */}
            <div className="flex-1 min-w-0 w-full">
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2.5 flex-wrap">
                    <h1 className="text-[18px] sm:text-[20px] font-bold" style={{ color: "var(--text-primary)" }}>
                      {user.displayName || "User"}
                    </h1>
                    <span className="badge badge-primary" style={{ fontSize: 10 }}>Pro</span>
                    <span className="badge badge-success" style={{ fontSize: 10 }}>Verified</span>
                  </div>
                  <p className="text-[13px] mt-1" style={{ color: "var(--text-muted)" }}>{user.email}</p>
                  <div className="flex items-center gap-4 mt-2 flex-wrap text-[11px]" style={{ color: "var(--text-dim)" }}>
                    <span className="flex items-center gap-1"><BriefcaseIcon /> Security Engineer</span>
                    <span className="flex items-center gap-1"><BuildingIcon /> Wardyn Corp</span>
                    <span className="flex items-center gap-1"><Calendar className="w-3 h-3" /> Joined {joinDate}</span>
                    {lastLogin && <span className="flex items-center gap-1"><Clock className="w-3 h-3" /> Last login {timeAgo(lastLogin.toISOString())}</span>}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {!editing ? (
                    <>
                      <button onClick={() => setEditing(true)} className="btn btn-sm btn-secondary">
                        <Edit3 className="w-3.5 h-3.5" /> Edit Profile
                      </button>
                      <Link href="/dashboard/settings" className="btn btn-sm btn-ghost">
                        <KeyRound className="w-3.5 h-3.5" /> Change Password
                      </Link>
                    </>
                  ) : (
                    <>
                      <button onClick={() => setEditing(false)} className="btn btn-sm btn-ghost"><X className="w-3.5 h-3.5" /></button>
                      <button onClick={saveProfile} disabled={saving} className="btn btn-sm btn-primary">
                        {saving ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Save className="w-3.5 h-3.5" />} Save
                      </button>
                    </>
                  )}
                </div>
              </div>
            </div>
          </div>
        </motion.div>

        {/* ════════════════════════════════════════════ STATS ═══ */}
        <motion.div {...fadeUp} transition={{ delay: 0.03 }}>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <StatCard icon={ScanSearch} label="Total Scans" value={stats.total} color="var(--info)" />
            <StatCard icon={FileText} label="Reports" value={stats.reports} color="var(--purple)" />
            <StatCard icon={ShieldCheck} label="Avg Score" value={`${stats.avgScore}`} color="var(--success)" />
            <StatCard icon={Clock} label="Last Scan" value={stats.lastScan ? timeAgo(stats.lastScan.scan_start) : "—"} color="var(--warning)" />
          </div>
        </motion.div>

        {/* ════════════════════════════════════ TWO-COLUMN ═══ */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">

          {/* ── Left: 2/3 ── */}
          <div className="lg:col-span-2 space-y-5">

            {/* ════════════════════════════════════ PERSONAL INFO ═══ */}
            <motion.div {...fadeUp} transition={{ delay: 0.06 }}>
              <SectionHead icon={User} title="Personal Information" />
              <div className="card p-5">
                {editing ? (
                  <div className="grid sm:grid-cols-2 gap-4">
                    <Field label="Full Name" value={form.name} onChange={(v) => setForm({ ...form, name: v })} />
                    <Field label="Email" value={user.email || ""} disabled />
                    <Field label="Company" value={form.company} onChange={(v) => setForm({ ...form, company: v })} placeholder="Your company" />
                    <Field label="Role" value={form.role} onChange={(v) => setForm({ ...form, role: v })} placeholder="Security Engineer" />
                    <Field label="Phone" value={form.phone} onChange={(v) => setForm({ ...form, phone: v })} placeholder="+1 (555) 000-0000" icon={Phone} />
                    <div>
                      <label className="text-[11px] font-semibold mb-1.5 block" style={{ color: "var(--text-dim)" }}>Timezone</label>
                      <select value={form.timezone} onChange={(e) => setForm({ ...form, timezone: e.target.value })} className="input text-[12px]">
                        <option>UTC</option><option>US/Eastern</option><option>US/Pacific</option><option>Europe/London</option><option>Asia/Tokyo</option>
                      </select>
                    </div>
                    <div>
                      <label className="text-[11px] font-semibold mb-1.5 block" style={{ color: "var(--text-dim)" }}>Language</label>
                      <select value={form.language} onChange={(e) => setForm({ ...form, language: e.target.value })} className="input text-[12px]">
                        <option>English</option><option>Spanish</option><option>French</option><option>German</option><option>Japanese</option>
                      </select>
                    </div>
                  </div>
                ) : (
                  <div className="grid sm:grid-cols-2 gap-x-8 gap-y-3">
                    <InfoRow label="Full Name" value={user.displayName || "Not set"} />
                    <InfoRow label="Email" value={user.email || "Not set"} />
                    <InfoRow label="Company" value={form.company || "Not set"} />
                    <InfoRow label="Role" value={form.role || "Not set"} />
                    <InfoRow label="Phone" value={form.phone || "Not set"} />
                    <InfoRow label="Timezone" value={form.timezone} />
                    <InfoRow label="Language" value={form.language} />
                  </div>
                )}
              </div>
            </motion.div>

            {/* ════════════════════════════════════ SECURITY ═══ */}
            <motion.div {...fadeUp} transition={{ delay: 0.09 }}>
              <SectionHead icon={Shield} title="Security" />
              <div className="card p-5">
                <div className="grid sm:grid-cols-2 gap-3">
                  <SecItem icon={Lock} label="Password" value="Strong" status="ok" />
                  <SecItem icon={ShieldCheck} label="Two-Factor Auth" value="Disabled" status="warn" action="Enable" />
                  <SecItem icon={Mail} label="Recovery Email" value={user.email || "Not set"} status="ok" />
                  <SecItem icon={Smartphone} label="Active Sessions" value="1 device" status="info" />
                  <SecItem icon={Clock} label="Last Password Change" value="Never" status="warn" action="Change" />
                  <SecItem icon={Eye} label="Login History" value="View all" status="info" action="View" />
                </div>
              </div>
            </motion.div>

            {/* ════════════════════════════════════ RECENT SCANS ═══ */}
            <motion.div {...fadeUp} transition={{ delay: 0.12 }}>
              <SectionHead icon={ScanSearch} title="Recent Scans" action={<Link href="/dashboard/scans" className="text-[11px] font-medium flex items-center gap-0.5" style={{ color: "var(--primary)" }}>View all <ChevronRight className="w-3 h-3" /></Link>} />
              <div className="card overflow-hidden">
                {loading ? (
                  <div className="p-5 space-y-3">{[1, 2, 3].map((i) => <div key={i} className="skeleton h-11 rounded-lg" />)}</div>
                ) : scans.length === 0 ? (
                  <div className="py-10 text-center">
                    <ScanSearch className="w-8 h-8 mx-auto mb-2" style={{ color: "var(--text-dim)", opacity: 0.3 }} />
                    <p className="text-[12px]" style={{ color: "var(--text-dim)" }}>No scans yet</p>
                    <Link href="/dashboard/scans" className="btn btn-sm btn-primary mt-3"><Plus className="w-3.5 h-3.5" /> Start a scan</Link>
                  </div>
                ) : (
                  <table className="w-full">
                    <thead>
                      <tr>
                        {["Target", "Status", "Score", "Findings", "Date"].map((h) => (
                          <th key={h} className="text-left text-[10px] font-semibold uppercase tracking-wider px-4 py-2.5" style={{ color: "var(--text-dim)", background: "var(--bg-body)", borderBottom: "1px solid var(--border)" }}>{h}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {scans.slice(0, 5).map((s, i) => {
                        const st = STATUS[s.status] || STATUS.queued;
                        const score = s.status === "completed" ? scoreOf(s.severity_summary || {}) : -1;
                        const sev = s.severity_summary || {};
                        return (
                          <tr key={s.scan_id || i} className="hover:bg-[var(--bg-card-hover)] transition-colors">
                            <td className="px-4 py-2.5 text-[12px] font-medium truncate max-w-[200px]" style={{ color: "var(--text-primary)", borderBottom: "1px solid var(--border-subtle)" }}>{s.target_url}</td>
                            <td className="px-4 py-2.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                              <span className="chip" style={{ background: `${st.color}10`, color: st.color, border: `1px solid ${st.color}20` }}>
                                {["scanning", "crawling", "analyzing"].includes(s.status) ? <Loader2 className="w-3 h-3 animate-spin" /> : <CheckCircle className="w-3 h-3" />}
                                {st.label}
                              </span>
                            </td>
                            <td className="px-4 py-2.5 text-[12px] font-bold font-mono" style={{ color: score >= 0 ? (score >= 90 ? "var(--success)" : score >= 75 ? "var(--info)" : score >= 60 ? "var(--warning)" : "var(--danger)") : "var(--text-dim)", borderBottom: "1px solid var(--border-subtle)" }}>
                              {score >= 0 ? score : "—"}
                            </td>
                            <td className="px-4 py-2.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                              <div className="flex items-center gap-1">
                                {sev.critical > 0 && <span className="chip" style={{ background: `${SEV.critical}10`, color: SEV.critical, fontSize: 10 }}>{sev.critical}C</span>}
                                {sev.high > 0 && <span className="chip" style={{ background: `${SEV.high}10`, color: SEV.high, fontSize: 10 }}>{sev.high}H</span>}
                                {sev.medium > 0 && <span className="chip" style={{ background: `${SEV.medium}10`, color: SEV.medium, fontSize: 10 }}>{sev.medium}M</span>}
                                {sev.low > 0 && <span className="chip" style={{ background: `${SEV.low}10`, color: SEV.low, fontSize: 10 }}>{sev.low}L</span>}
                                {(sev.critical || 0) + (sev.high || 0) + (sev.medium || 0) + (sev.low || 0) === 0 && <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>—</span>}
                              </div>
                            </td>
                            <td className="px-4 py-2.5 text-[11px] whitespace-nowrap" style={{ color: "var(--text-dim)", borderBottom: "1px solid var(--border-subtle)" }}>{timeAgo(s.scan_start)}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>
            </motion.div>
          </div>

          {/* ── Right: 1/3 ── */}
          <div className="space-y-5">

            {/* ════════════════════════════════════ SUBSCRIPTION ═══ */}
            <motion.div {...fadeUp} transition={{ delay: 0.06 }}>
              <SectionHead icon={CreditCard} title="Subscription" />
              <div className="card p-5 space-y-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-[15px] font-bold" style={{ color: "var(--text-primary)" }}>Pro Plan</p>
                    <p className="text-[11px] mt-0.5" style={{ color: "var(--text-dim)" }}>$99/mo · Renews Aug 23</p>
                  </div>
                  <Link href="/dashboard/billing" className="btn btn-xs btn-primary">Upgrade</Link>
                </div>
                <UsageBar label="Scans" used={stats.total} max={500} color="var(--info)" />
                <UsageBar label="Reports" used={stats.reports} max={200} color="var(--purple)" />
                <UsageBar label="Storage" used={2.4} max={10} color="var(--success)" unit="GB" />
                <Link href="/dashboard/billing" className="flex items-center gap-1 text-[11px] font-medium pt-1" style={{ color: "var(--primary)" }}>
                  Manage billing <ChevronRight className="w-3 h-3" />
                </Link>
              </div>
            </motion.div>

            {/* ════════════════════════════════════ PREFERENCES ═══ */}
            <motion.div {...fadeUp} transition={{ delay: 0.09 }}>
              <SectionHead icon={Palette} title="Preferences" />
              <div className="card p-5 space-y-3">
                <div>
                  <label className="text-[11px] font-semibold mb-1.5 block" style={{ color: "var(--text-dim)" }}>Theme</label>
                  <div className="flex gap-1 p-0.5 rounded-lg" style={{ background: "var(--bg-body)", border: "1px solid var(--border)" }}>
                    {(["light", "dark", "system"] as const).map((t) => (
                      <button key={t} onClick={() => setPrefTheme(t)} className="flex-1 py-1.5 rounded-md text-[11px] font-medium transition-all capitalize"
                        style={{ background: prefTheme === t ? "var(--bg-surface)" : "transparent", color: prefTheme === t ? "var(--text-primary)" : "var(--text-dim)", boxShadow: prefTheme === t ? "var(--shadow-xs)" : "none" }}>
                        {t}
                      </button>
                    ))}
                  </div>
                </div>
                <ToggleRow label="Email notifications" desc="Security alerts via email" checked={prefEmail} onChange={setPrefEmail} />
                <ToggleRow label="Push notifications" desc="Browser push alerts" checked={prefPush} onChange={setPrefPush} />
                <ToggleRow label="Auto report generation" desc="After each scan completes" checked={prefAutoReport} onChange={setPrefAutoReport} />
              </div>
            </motion.div>

            {/* ════════════════════════════════════ DANGER ZONE ═══ */}
            <motion.div {...fadeUp} transition={{ delay: 0.12 }}>
              <div className="card p-5" style={{ border: "1px solid var(--danger-strong)" }}>
                <SectionHead icon={AlertTriangle} title="Danger Zone" />
                <div className="space-y-2">
                  <DangerRow icon={LogOut} label="Sign Out" desc="Sign out from this device" onClick={logout} />
                  <DangerRow icon={Download} label="Export Data" desc="Download all your data" onClick={() => setShowExport(true)} />
                  <DangerRow icon={Trash2} label="Delete Account" desc="Permanently delete your account" onClick={() => setShowDelete(true)} danger />
                </div>
              </div>
            </motion.div>
          </div>
        </div>
      </div>

      {/* ── Dialogs ── */}
      <Dialog open={showDelete} onClose={() => setShowDelete(false)} title="Delete Account" desc="This is permanent. All data, scans, and reports will be deleted." confirm={deleting ? "Deleting..." : "Delete Account"} danger onConfirm={deleteAccount} />
      <Dialog open={showExport} onClose={() => setShowExport(false)} title="Export Data" desc="We'll prepare a download link and email it to you." confirm="Request Export" onConfirm={() => setShowExport(false)} />
    </div>
  );
}

/* ═══════════════════════════════════════════════ */
/*  SUB-COMPONENTS                                */
/* ═══════════════════════════════════════════════ */

function SectionHead({ icon: Icon, title, action }: { icon: any; title: string; action?: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between mb-3">
      <div className="flex items-center gap-2">
        <Icon className="w-4 h-4" style={{ color: "var(--primary)" }} />
        <h2 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>{title}</h2>
      </div>
      {action}
    </div>
  );
}

function StatCard({ icon: Icon, label, value, color }: { icon: any; label: string; value: string | number; color: string }) {
  return (
    <div className="stat-card flex items-center gap-3">
      <div className="w-9 h-9 rounded-lg flex items-center justify-center shrink-0" style={{ background: `${color}10` }}>
        <Icon className="w-4 h-4" style={{ color }} />
      </div>
      <div className="min-w-0">
        <p className="text-[10px] font-medium uppercase tracking-wider" style={{ color: "var(--text-dim)" }}>{label}</p>
        <p className="text-[18px] font-bold leading-tight" style={{ color: "var(--text-primary)", letterSpacing: "-0.03em" }}>{value}</p>
      </div>
    </div>
  );
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between py-1.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
      <span className="text-[12px]" style={{ color: "var(--text-dim)" }}>{label}</span>
      <span className="text-[12px] font-medium text-right truncate ml-4" style={{ color: "var(--text-primary)" }}>{value}</span>
    </div>
  );
}

function Field({ label, value, onChange, placeholder, disabled, icon: Icon }: {
  label: string; value: string; onChange?: (v: string) => void; placeholder?: string; disabled?: boolean; icon?: any;
}) {
  return (
    <div>
      <label className="text-[11px] font-semibold mb-1.5 block" style={{ color: "var(--text-dim)" }}>{label}</label>
      <div className="relative">
        {Icon && <Icon className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5" style={{ color: "var(--text-dim)" }} />}
        <input
          type="text" value={value} onChange={(e) => onChange?.(e.target.value)} placeholder={placeholder} disabled={disabled}
          className="input text-[12px]" style={{ paddingLeft: Icon ? 32 : 12, opacity: disabled ? 0.6 : 1 }}
        />
      </div>
    </div>
  );
}

function SecItem({ icon: Icon, label, value, status, action }: {
  icon: any; label: string; value: string; status: "ok" | "warn" | "info"; action?: string;
}) {
  const c = { ok: "var(--success)", warn: "var(--warning)", info: "var(--info)" };
  return (
    <div className="flex items-center justify-between p-3 rounded-lg" style={{ background: "var(--bg-body)", border: "1px solid var(--border-subtle)" }}>
      <div className="flex items-center gap-2.5 min-w-0">
        <div className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0" style={{ background: `${c[status]}10` }}>
          <Icon className="w-3.5 h-3.5" style={{ color: c[status] }} />
        </div>
        <div className="min-w-0">
          <p className="text-[11px] font-medium" style={{ color: "var(--text-primary)" }}>{label}</p>
          <p className="text-[10px] truncate" style={{ color: "var(--text-dim)" }}>{value}</p>
        </div>
      </div>
      {action && <button className="btn btn-xs btn-ghost shrink-0" style={{ color: "var(--primary)" }}>{action}</button>}
    </div>
  );
}

function UsageBar({ label, used, max, color, unit }: { label: string; used: number; max: number; color: string; unit?: string }) {
  const pct = max > 0 ? Math.min(100, (used / max) * 100) : 0;
  return (
    <div>
      <div className="flex items-center justify-between mb-1">
        <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>{label}</span>
        <span className="text-[10px] font-mono" style={{ color: "var(--text-dim)" }}>{used}{unit ? unit : ""} / {max}{unit ? unit : ""}</span>
      </div>
      <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--border-subtle)" }}>
        <motion.div className="h-full rounded-full" initial={{ width: 0 }} animate={{ width: `${pct}%` }} transition={{ duration: 0.8, ease: [0.22, 1, 0.36, 1] }} style={{ background: color }} />
      </div>
    </div>
  );
}

function ToggleRow({ label, desc, checked, onChange }: { label: string; desc: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex items-center justify-between py-1">
      <div className="min-w-0">
        <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{label}</p>
        <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>{desc}</p>
      </div>
      <button onClick={() => onChange(!checked)} className="relative w-8 h-[18px] rounded-full shrink-0 ml-3 transition-colors" style={{ background: checked ? "var(--primary)" : "var(--border-medium)" }}>
        <div className="absolute top-[2px] left-[2px] w-[14px] h-[14px] rounded-full bg-white transition-transform" style={{ transform: checked ? "translateX(14px)" : "translateX(0)" }} />
      </button>
    </div>
  );
}

function DangerRow({ icon: Icon, label, desc, onClick, danger }: { icon: any; label: string; desc: string; onClick: () => void; danger?: boolean }) {
  return (
    <div className="flex items-center justify-between py-2.5" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
      <div className="flex items-center gap-2.5 min-w-0">
        <Icon className="w-3.5 h-3.5 shrink-0" style={{ color: danger ? "var(--danger)" : "var(--text-dim)" }} />
        <div className="min-w-0">
          <p className="text-[12px] font-medium" style={{ color: danger ? "var(--danger)" : "var(--text-primary)" }}>{label}</p>
          <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>{desc}</p>
        </div>
      </div>
      <button onClick={onClick} className={`btn btn-xs shrink-0 ${danger ? "btn-danger" : "btn-ghost"}`}>{label}</button>
    </div>
  );
}

function Dialog({ open, onClose, title, desc, confirm, danger, onConfirm }: {
  open: boolean; onClose: () => void; title: string; desc: string; confirm: string; danger?: boolean; onConfirm: () => void;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center p-4" style={{ background: "var(--bg-overlay)", backdropFilter: "blur(4px)" }}>
      <motion.div initial={{ opacity: 0, scale: 0.96 }} animate={{ opacity: 1, scale: 1 }} className="card w-full max-w-sm p-5">
        <h3 className="text-[15px] font-bold" style={{ color: "var(--text-primary)" }}>{title}</h3>
        <p className="text-[12px] mt-2" style={{ color: "var(--text-muted)" }}>{desc}</p>
        <div className="flex gap-2 mt-4">
          <button onClick={onClose} className="btn btn-sm btn-secondary flex-1">Cancel</button>
          <button onClick={onConfirm} className={`btn btn-sm flex-1 ${danger ? "btn-danger" : "btn-primary"}`}>{confirm}</button>
        </div>
      </motion.div>
    </div>
  );
}

/* ── Inline SVG icons for missing Lucide items ── */
function BriefcaseIcon() {
  return <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect width="20" height="14" x="2" y="7" rx="2" ry="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/></svg>;
}
function BuildingIcon() {
  return <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect width="16" height="20" x="4" y="2" rx="2" ry="2"/><path d="M9 22v-4h6v4"/><path d="M8 6h.01"/><path d="M16 6h.01"/><path d="M12 6h.01"/><path d="M12 10h.01"/><path d="M12 14h.01"/><path d="M16 10h.01"/><path d="M16 14h.01"/><path d="M8 10h.01"/><path d="M8 14h.01"/></svg>;
}
