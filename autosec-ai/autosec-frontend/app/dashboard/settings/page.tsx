'use client';

import { useState } from "react";
import { motion } from "framer-motion";
import Link from "next/link";
import {
  Building2, Users, FolderKanban, ScanSearch, Puzzle,
  Key, Bell, CreditCard, Shield, AlertTriangle, Check,
  Copy, Trash2, Plus, ExternalLink, Globe, Clock, Save,
  Lock, Mail, Webhook, UserPlus, LogOut,
  RefreshCw, Search, Filter, RotateCw, X, Eye, EyeOff,
  Zap, Server, Code, GitFork, Signal, Calendar,
  ArrowRight, Download, Upload, Play, Settings as SettingsIcon,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import { SettingsSidebar } from "./components/SettingsSidebar";

const EASE = [0.22, 1, 0.36, 1] as const;

/* ── Sidebar structure ──────────────────────────────────────── */
const SIDEBAR_SECTIONS = [
  {
    category: "Workspace",
    items: [
      { key: "general", label: "General", icon: Building2 },
      { key: "team", label: "Team & Access", icon: Users },
      { key: "projects", label: "Projects", icon: FolderKanban },
    ],
  },
  {
    category: "Configuration",
    items: [
      { key: "scan-config", label: "Scan Configuration", icon: ScanSearch },
      { key: "integrations", label: "Integrations", icon: Puzzle },
      { key: "api-keys", label: "API Keys", icon: Key },
    ],
  },
  {
    category: "Account",
    items: [
      { key: "security", label: "Security", icon: Shield },
      { key: "billing", label: "Billing", icon: CreditCard },
    ],
  },
];

/* ── Reusable section wrapper ───────────────────────────────── */
function Section({ title, description, children }: { title: string; description: string; children: React.ReactNode }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, ease: EASE }}
      className="space-y-5"
    >
      <div>
        <h2 className="text-[18px] font-bold" style={{ color: "var(--text-primary)" }}>{title}</h2>
        <p className="text-[13px] mt-1" style={{ color: "var(--text-muted)" }}>{description}</p>
      </div>
      {children}
    </motion.div>
  );
}

function Card({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <div className={`card p-5 ${className}`}>{children}</div>;
}

function Toggle({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <button
      type="button"
      onClick={() => onChange(!checked)}
      className="relative w-9 h-5 rounded-full flex items-center px-0.5 transition-colors shrink-0"
      style={{ background: checked ? "var(--primary)" : "var(--border-medium)" }}
    >
      <div className="w-4 h-4 rounded-full transition-transform duration-200" style={{ background: "#fff", transform: checked ? "translateX(16px)" : "translateX(0)" }} />
    </button>
  );
}

function Select({ value, onChange, options }: { value: string; onChange: (v: string) => void; options: { value: string; label: string }[] }) {
  return (
    <select value={value} onChange={e => onChange(e.target.value)} className="input text-[12px]">
      {options.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
    </select>
  );
}

function Field({ label, desc, children }: { label: string; desc?: string; children: React.ReactNode }) {
  return (
    <div>
      <label className="block text-[11px] font-semibold mb-1" style={{ color: "var(--text-dim)" }}>{label}</label>
      {desc && <p className="text-[10px] mb-1.5" style={{ color: "var(--text-muted)" }}>{desc}</p>}
      {children}
    </div>
  );
}

function Divider() {
  return <div className="my-5" style={{ borderTop: "1px solid var(--border-subtle)" }} />;
}

/* ── SECTION: General ───────────────────────────────────────── */
function GeneralSection() {
  const { user } = useAuth();
  return (
    <Section title="General" description="Manage your workspace name, URL, and default settings.">
      <Card>
        <div className="flex items-center gap-4 mb-5">
          <div className="w-14 h-14 rounded-xl flex items-center justify-center font-bold text-xl text-white shrink-0" style={{ background: "linear-gradient(135deg, var(--primary), var(--purple))" }}>
            {(user?.displayName?.[0] ?? user?.email?.[0] ?? "W").toUpperCase()}
          </div>
          <div>
            <p className="text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>{user?.displayName || "Wardyn Workspace"}</p>
            <p className="text-[12px]" style={{ color: "var(--text-muted)" }}>Upload a new logo</p>
          </div>
          <button className="ml-auto btn btn-sm btn-secondary">
            <Upload className="w-3 h-3" /> Upload Logo
          </button>
        </div>
        <div className="grid sm:grid-cols-2 gap-4">
          <Field label="Workspace Name">
            <input type="text" defaultValue="Wardyn Workspace" className="input text-[12px]" />
          </Field>
          <Field label="Workspace URL">
            <input type="text" defaultValue="wardyn-workspace" className="input text-[12px]" />
          </Field>
          <Field label="Default Timezone" desc="Used for scan scheduling and report timestamps.">
            <Select value="UTC" onChange={() => {}} options={[
              { value: "UTC", label: "UTC (Coordinated Universal Time)" },
              { value: "US/Eastern", label: "US/Eastern (ET)" },
              { value: "US/Pacific", label: "US/Pacific (PT)" },
              { value: "Europe/London", label: "Europe/London (GMT)" },
              { value: "Asia/Tokyo", label: "Asia/Tokyo (JST)" },
            ]} />
          </Field>
          <Field label="Default Scan Region" desc="Preferred infrastructure region for scans.">
            <Select value="auto" onChange={() => {}} options={[
              { value: "auto", label: "Auto (fastest available)" },
              { value: "us-east", label: "US East (N. Virginia)" },
              { value: "us-west", label: "US West (Oregon)" },
              { value: "eu-west", label: "EU West (Ireland)" },
              { value: "ap-southeast", label: "Asia Pacific (Singapore)" },
            ]} />
          </Field>
        </div>
        <Divider />
        <div className="flex items-center justify-between">
          <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>Changes are applied immediately.</p>
          <button className="btn btn-sm btn-primary"><Save className="w-3 h-3" /> Save Changes</button>
        </div>
      </Card>

      {/* Danger Zone */}
      <Card className="!border-[var(--danger-strong)]">
        <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--danger)" }}>Danger Zone</h3>
        <div className="space-y-3">
          <div className="flex items-center justify-between p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
            <div>
              <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>Archive Workspace</p>
              <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>Pause all scans and suspend the workspace. Data is preserved.</p>
            </div>
            <button className="btn btn-sm btn-secondary">Archive</button>
          </div>
          <div className="flex items-center justify-between p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
            <div>
              <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>Transfer Ownership</p>
              <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>Transfer workspace ownership to another admin.</p>
            </div>
            <button className="btn btn-sm btn-secondary">Transfer</button>
          </div>
          <Divider />
          <div className="flex items-center justify-between">
            <div>
              <p className="text-[12px] font-medium" style={{ color: "var(--danger)" }}>Delete Workspace</p>
              <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>Permanently delete the workspace and all data. This cannot be undone.</p>
            </div>
            <button className="btn btn-sm btn-danger"><Trash2 className="w-3 h-3" /> Delete Workspace</button>
          </div>
        </div>
      </Card>
    </Section>
  );
}

/* ── SECTION: Team & Access ─────────────────────────────────── */
function TeamSection() {
  const members = [
    { name: "Alex Chen", email: "alex@company.com", role: "Admin", avatar: "AC", status: "Active", color: "var(--success)" },
    { name: "Sarah Kim", email: "sarah@company.com", role: "Developer", avatar: "SK", status: "Active", color: "var(--success)" },
    { name: "Mike Rivera", email: "mike@company.com", role: "Security Analyst", avatar: "MR", status: "Invited", color: "var(--warning)" },
    { name: "Priya Sharma", email: "priya@company.com", role: "Viewer", avatar: "PS", status: "Active", color: "var(--success)" },
  ];

  return (
    <Section title="Team & Access" description="Manage team members, roles, and authentication settings.">
      <Card>
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>Members</h3>
          <button className="btn btn-sm btn-primary"><UserPlus className="w-3 h-3" /> Invite Member</button>
        </div>
        <div className="space-y-1">
          {members.map((m, i) => (
            <div key={i} className="flex items-center gap-3 p-3 rounded-lg transition-colors"
              style={{ border: "1px solid var(--border-subtle)" }}
              onMouseEnter={e => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
              onMouseLeave={e => { e.currentTarget.style.background = "transparent"; }}
            >
              <div className="w-9 h-9 rounded-lg flex items-center justify-center text-[11px] font-bold shrink-0" style={{ background: "var(--primary-subtle)", color: "var(--primary)" }}>
                {m.avatar}
              </div>
              <div className="flex-1 min-w-0">
                <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{m.name}</p>
                <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>{m.email}</p>
              </div>
              <span className="text-[11px] font-medium px-2 py-0.5 rounded" style={{ background: "var(--bg-inset)", color: "var(--text-muted)" }}>
                {m.role}
              </span>
              <span className="chip text-[10px]" style={{ background: `color-mix(in srgb, ${m.color} 10%, transparent)`, color: m.color, border: `1px solid color-mix(in srgb, ${m.color} 20%, transparent)` }}>
                {m.status}
              </span>
              <button className="btn btn-xs btn-ghost"><SettingsIcon className="w-3 h-3" /></button>
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Roles & Permissions</h3>
        <div className="space-y-3">
          {[
            { role: "Admin", desc: "Full workspace access. Manage team, billing, and configuration.", color: "var(--primary)" },
            { role: "Developer", desc: "Run scans, view results, and manage targets.", color: "var(--purple)" },
            { role: "Security Analyst", desc: "View findings, generate reports, and configure rules.", color: "var(--cyan)" },
            { role: "Viewer", desc: "Read-only access to scans and reports.", color: "var(--text-muted)" },
          ].map((r) => (
            <div key={r.role} className="flex items-center gap-3 p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
              <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: `color-mix(in srgb, ${r.color} 10%, transparent)` }}>
                <Users className="w-4 h-4" style={{ color: r.color }} />
              </div>
              <div className="flex-1">
                <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{r.role}</p>
                <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>{r.desc}</p>
              </div>
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Authentication</h3>
        <div className="space-y-3">
          {[
            { icon: Shield, label: "Single Sign-On (SSO)", desc: "SAML 2.0, OIDC, or Google Workspace", enabled: false },
            { icon: Lock, label: "Multi-Factor Authentication", desc: "Require MFA for all team members", enabled: true },
            { icon: Mail, label: "SCIM Provisioning", desc: "Auto-provision users from your identity provider", enabled: false },
          ].map((item) => (
            <div key={item.label} className="flex items-center justify-between p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: "var(--primary-subtle)" }}>
                  <item.icon className="w-4 h-4" style={{ color: "var(--primary)" }} />
                </div>
                <div>
                  <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{item.label}</p>
                  <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>{item.desc}</p>
                </div>
              </div>
              <Toggle checked={item.enabled} onChange={() => {}} />
            </div>
          ))}
        </div>
      </Card>
    </Section>
  );
}

/* ── SECTION: Projects ──────────────────────────────────────── */
function ProjectsSection() {
  const integrations = [
    { name: "GitHub", icon: Code, connected: true, repos: 4 },
    { name: "GitLab", icon: GitFork, connected: false, repos: 0 },
    { name: "Azure DevOps", icon: Server, connected: false, repos: 0 },
    { name: "Bitbucket", icon: GitFork, connected: false, repos: 0 },
  ];

  return (
    <Section title="Projects" description="Connect your code repositories and manage environments.">
      <Card>
        <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Connected Applications</h3>
        <div className="grid sm:grid-cols-2 gap-3">
          {integrations.map((app) => (
            <div key={app.name} className="flex items-center gap-3 p-3 rounded-lg transition-colors" style={{ border: "1px solid var(--border-subtle)" }}
              onMouseEnter={e => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
              onMouseLeave={e => { e.currentTarget.style.background = "transparent"; }}
            >
              <div className="w-9 h-9 rounded-lg flex items-center justify-center shrink-0" style={{ background: "var(--bg-inset)" }}>
                <app.icon className="w-4.5 h-4.5" style={{ color: app.connected ? "var(--primary)" : "var(--text-dim)" }} />
              </div>
              <div className="flex-1">
                <div className="flex items-center gap-2">
                  <span className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{app.name}</span>
                  {app.connected && <span className="w-1.5 h-1.5 rounded-full" style={{ background: "var(--success)" }} />}
                </div>
                <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                  {app.connected ? `${app.repos} repositories connected` : "Not connected"}
                </p>
              </div>
              <button className={`btn btn-xs ${app.connected ? "btn-ghost" : "btn-primary"}`}>
                {app.connected ? "Manage" : "Connect"}
              </button>
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Environments</h3>
        <div className="space-y-3">
          {["Production", "Staging", "Development"].map((env) => (
            <div key={env} className="flex items-center justify-between p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: "var(--bg-inset)" }}>
                  <Globe className="w-4 h-4" style={{ color: "var(--primary)" }} />
                </div>
                <div>
                  <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{env}</p>
                  <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                    {env === "Production" ? "example.com, api.example.com" : env === "Staging" ? "staging.example.com" : "localhost:3000"}
                  </p>
                </div>
              </div>
              <button className="btn btn-xs btn-ghost"><SettingsIcon className="w-3 h-3" /></button>
            </div>
          ))}
        </div>
      </Card>
    </Section>
  );
}

/* ── SECTION: Scan Configuration ─────────────────────────────── */
function ScanConfigSection() {
  return (
    <Section title="Scan Configuration" description="Configure default scan policies, authentication, and scheduling.">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card>
          <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Scan Policy</h3>
          <div className="space-y-3">
            <Field label="Default Scan Policy">
              <Select value="standard" onChange={() => {}} options={[
                { value: "standard", label: "Standard — Balanced depth and speed" },
                { value: "deep", label: "Deep — Maximum coverage (slower)" },
                { value: "quick", label: "Quick — Surface-level checks (fast)" },
                { value: "custom", label: "Custom — User-defined policy" },
              ]} />
            </Field>
            <Field label="Authentication Profile" desc="Credentials for authenticated scanning.">
              <Select value="none" onChange={() => {}} options={[
                { value: "none", label: "No authentication" },
                { value: "basic", label: "Basic Auth" },
                { value: "form", label: "Form-based Login" },
                { value: "oauth", label: "OAuth 2.0 / SSO" },
                { value: "custom", label: "Custom Header / Token" },
              ]} />
            </Field>
            <Field label="Custom Headers" desc="Headers to include in every scan request.">
              <input type="text" placeholder="Authorization: Bearer ***" className="input text-[12px]" />
            </Field>
          </div>
        </Card>

        <Card>
          <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Limits & Scheduling</h3>
          <div className="space-y-3">
            <Field label="Rate Limiting (req/s)" desc="Requests per second per scanner.">
              <input type="number" defaultValue={50} className="input text-[12px]" />
            </Field>
            <Field label="Crawler Depth">
              <Select value="5" onChange={() => {}} options={[
                { value: "2", label: "Shallow — 2 levels" },
                { value: "5", label: "Moderate — 5 levels" },
                { value: "10", label: "Deep — 10 levels" },
                { value: "unlimited", label: "Unlimited" },
              ]} />
            </Field>
            <Field label="Maximum Scan Duration">
              <Select value="60" onChange={() => {}} options={[
                { value: "15", label: "15 minutes" },
                { value: "30", label: "30 minutes" },
                { value: "60", label: "1 hour" },
                { value: "120", label: "2 hours" },
                { value: "unlimited", label: "No limit" },
              ]} />
            </Field>
          </div>
        </Card>
      </div>

      <Card>
        <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Scheduling</h3>
        <div className="space-y-3">
          <div className="flex items-center justify-between p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: "var(--primary-subtle)" }}>
                <Calendar className="w-4 h-4" style={{ color: "var(--primary)" }} />
              </div>
              <div>
                <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>Auto-scan after deployment</p>
                <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>Automatically trigger a scan when new code is deployed.</p>
              </div>
            </div>
            <Toggle checked={true} onChange={() => {}} />
          </div>
          <div className="flex items-center justify-between p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: "var(--primary-subtle)" }}>
                <Clock className="w-4 h-4" style={{ color: "var(--primary)" }} />
              </div>
              <div>
                <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>Recurring schedule</p>
                <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>Run scans on a recurring weekly or daily schedule.</p>
              </div>
            </div>
            <Toggle checked={false} onChange={() => {}} />
          </div>
        </div>
      </Card>
    </Section>
  );
}

/* ── SECTION: Integrations ──────────────────────────────────── */
function IntegrationsSection() {
  const integrations = [
    { name: "Slack", icon: Bell, connected: true, color: "var(--primary)" },
    { name: "Microsoft Teams", icon: Users, connected: false, color: "var(--purple)" },
    { name: "Discord", icon: Bell, connected: false, color: "var(--cyan)" },
    { name: "Jira", icon: Puzzle, connected: true, color: "var(--primary)" },
    { name: "Linear", icon: Zap, connected: false, color: "var(--purple)" },
    { name: "PagerDuty", icon: Signal, connected: false, color: "var(--danger)" },
    { name: "Webhook URL", icon: Webhook, connected: true, color: "var(--success)" },
  ];

  return (
    <Section title="Integrations" description="Connect Wardyn with your development and operations tools.">
      <div className="grid sm:grid-cols-2 gap-3">
        {integrations.map((app) => (
          <Card key={app.name} className="!p-4">
            <div className="flex items-center gap-3 mb-3">
              <div className="w-9 h-9 rounded-lg flex items-center justify-center shrink-0" style={{ background: `color-mix(in srgb, ${app.color} 10%, transparent)` }}>
                <app.icon className="w-4.5 h-4.5" style={{ color: app.color }} />
              </div>
              <div className="flex-1">
                <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{app.name}</p>
                <p className="text-[10px]" style={{ color: app.connected ? "var(--success)" : "var(--text-dim)" }}>
                  {app.connected ? "Connected" : "Not connected"}
                </p>
              </div>
              <div className="flex gap-1.5">
                {app.connected && <button className="btn btn-xs btn-ghost"><RefreshCw className="w-3 h-3" /></button>}
                <button className={`btn btn-xs ${app.connected ? "btn-secondary" : "btn-primary"}`}>
                  {app.connected ? "Configure" : "Connect"}
                </button>
              </div>
            </div>
          </Card>
        ))}
      </div>

      <Card>
        <h3 className="text-[13px] font-semibold mb-3" style={{ color: "var(--text-primary)" }}>Webhook Endpoints</h3>
        <div className="space-y-2">
          {["https://hooks.wardyn.dev/webhook/security", "https://hooks.wardyn.dev/webhook/deploy"].map((url) => (
            <div key={url} className="flex items-center gap-2 p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
              <Webhook className="w-4 h-4 shrink-0" style={{ color: "var(--text-dim)" }} />
              <code className="flex-1 text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>{url}</code>
              <button className="btn btn-xs btn-ghost"><Copy className="w-3 h-3" /></button>
              <button className="btn btn-xs btn-ghost"><ExternalLink className="w-3 h-3" /></button>
            </div>
          ))}
          <button className="btn btn-sm btn-secondary w-full mt-2"><Plus className="w-3 h-3" /> Add Webhook</button>
        </div>
      </Card>
    </Section>
  );
}

/* ── SECTION: API Keys ──────────────────────────────────────── */
function APIKeysSection() {
  const keys = [
    { name: "Production API", env: "Production", permissions: "Read + Write", created: "Jan 15, 2026", createdBy: "Admin", lastUsed: "2 min ago", expiry: "Never" },
    { name: "Development Key", env: "Development", permissions: "Read", created: "Mar 8, 2026", createdBy: "Developer", lastUsed: "1h ago", expiry: "Jun 8, 2026" },
    { name: "CI/CD Token", env: "CI/CD", permissions: "Write", created: "Feb 20, 2026", createdBy: "Admin", lastUsed: "3h ago", expiry: "Aug 20, 2026" },
  ];

  const envColors: Record<string, string> = {
    Production: "var(--danger)", Development: "var(--primary)", "CI/CD": "var(--purple)",
  };

  return (
    <Section title="API Keys" description="Manage API keys for programmatic access to Wardyn.">
      <Card>
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2" style={{ color: "var(--text-dim)" }} />
              <input type="text" placeholder="Search keys..." className="input text-[11px] pl-8" style={{ width: 220 }} />
            </div>
            <button className="btn btn-xs btn-ghost"><Filter className="w-3 h-3" /> Filter</button>
          </div>
          <button className="btn btn-sm btn-primary"><Plus className="w-3 h-3" /> Generate Key</button>
        </div>
        <div className="space-y-2">
          {keys.map((key) => (
            <div key={key.name} className="flex items-center gap-4 p-3.5 rounded-lg transition-colors" style={{ border: "1px solid var(--border-subtle)" }}
              onMouseEnter={e => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
              onMouseLeave={e => { e.currentTarget.style.background = "transparent"; }}
            >
              <div className="w-9 h-9 rounded-lg flex items-center justify-center shrink-0" style={{ background: "var(--bg-inset)" }}>
                <Key className="w-4 h-4" style={{ color: "var(--primary)" }} />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-0.5">
                  <span className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{key.name}</span>
                  <span className="text-[9px] font-semibold px-1.5 py-0.5 rounded" style={{ background: `color-mix(in srgb, ${envColors[key.env]} 10%, transparent)`, color: envColors[key.env] }}>
                    {key.env}
                  </span>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-[10px]" style={{ color: "var(--text-dim)" }}>{key.permissions}</span>
                  <span className="text-[10px]" style={{ color: "var(--text-dim)" }}>Created by {key.createdBy}</span>
                  <span className="text-[10px]" style={{ color: "var(--text-dim)" }}>Last used: {key.lastUsed}</span>
                  {key.expiry !== "Never" && <span className="text-[10px]" style={{ color: "var(--warning)" }}>Expires: {key.expiry}</span>}
                </div>
              </div>
              <div className="flex items-center gap-1">
                <button className="btn btn-xs btn-ghost"><RotateCw className="w-3 h-3" /></button>
                <button className="btn btn-xs btn-ghost"><Copy className="w-3 h-3" /></button>
                <button className="btn btn-xs btn-ghost" style={{ color: "var(--danger)" }}><Trash2 className="w-3 h-3" /></button>
              </div>
            </div>
          ))}
        </div>
      </Card>
    </Section>
  );
}

/* ── SECTION: Billing ────────────────────────────────────────── */
function BillingSection() {
  return (
    <Section title="Billing" description="Manage your subscription, usage, and invoices.">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <Card className="lg:col-span-2">
          <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Current Plan</h3>
          <div className="flex items-start justify-between mb-4">
            <div>
              <p className="text-[20px] font-bold font-display" style={{ color: "var(--text-primary)" }}>Enterprise</p>
              <p className="text-[12px] mt-1" style={{ color: "var(--text-muted)" }}>$499/month &middot; Annual billing</p>
            </div>
            <Link href="#" className="btn btn-sm btn-primary"><ArrowRight className="w-3 h-3" /> Upgrade Plan</Link>
          </div>
          <div className="grid grid-cols-3 gap-3 mb-4">
            {[
              { label: "Scans Used", value: "124 / 500", color: "var(--primary)" },
              { label: "Team Members", value: "4 / 25", color: "var(--success)" },
              { label: "API Calls", value: "12.5K / 100K", color: "var(--purple)" },
            ].map((m) => (
              <div key={m.label} className="p-3 rounded-lg" style={{ background: "var(--bg-inset)" }}>
                <p className="text-[10px] font-medium" style={{ color: "var(--text-dim)" }}>{m.label}</p>
                <p className="text-[14px] font-bold mt-1 font-mono" style={{ color: m.color }}>{m.value}</p>
              </div>
            ))}
          </div>
          <div className="h-2 rounded-full overflow-hidden" style={{ background: "var(--bg-inset)" }}>
            <div className="h-full rounded-full" style={{ width: "25%", background: "linear-gradient(90deg, var(--primary), var(--purple))" }} />
          </div>
          <p className="text-[10px] mt-1.5" style={{ color: "var(--text-dim)" }}>25% of monthly scan quota used. Resets in 18 days.</p>
        </Card>

        <Card>
          <h3 className="text-[13px] font-semibold mb-3" style={{ color: "var(--text-primary)" }}>Quick Actions</h3>
          <div className="space-y-2">
            {[
              { icon: Download, label: "View Invoices" },
              { icon: CreditCard, label: "Update Payment" },
              { icon: RefreshCw, label: "Change Plan" },
            ].map((a) => (
              <button key={a.label} className="w-full flex items-center gap-2.5 p-2.5 rounded-lg text-[12px] font-medium transition-colors" style={{ color: "var(--text-secondary)" }}
                onMouseEnter={e => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
                onMouseLeave={e => { e.currentTarget.style.background = "transparent"; }}
              >
                <a.icon className="w-4 h-4" /> {a.label}
              </button>
            ))}
          </div>
        </Card>
      </div>
    </Section>
  );
}

/* ── SECTION: Security ───────────────────────────────────────────────────────────── */
function SecuritySection() {
  return (
    <Section title="Security" description="Manage authentication, sessions, and security policies.">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card>
          <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Multi-Factor Authentication</h3>
          <div className="space-y-3">
            {[
              { label: "MFA via Authenticator App", desc: "TOTP-based 2FA", enabled: true },
              { label: "MFA via SMS", desc: "Phone-based verification", enabled: false },
              { label: "Hardware Security Key", desc: "WebAuthn / FIDO2", enabled: false },
              { label: "Enforce MFA for all members", desc: "Require MFA across the workspace", enabled: false },
            ].map((item) => (
              <div key={item.label} className="flex items-center justify-between p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
                <div>
                  <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{item.label}</p>
                  <p className="text-[10px]" style={{ color: "var(--text-dim)" }}>{item.desc}</p>
                </div>
                <Toggle checked={item.enabled} onChange={() => {}} />
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Active Sessions</h3>
          <div className="space-y-2">
            {[
              { device: "Chrome on macOS", ip: "203.0.113.42", time: "Current session", current: true },
              { device: "Firefox on Windows", ip: "198.51.100.7", time: "2h ago", current: false },
              { device: "Mobile Safari", ip: "192.0.2.15", time: "1d ago", current: false },
            ].map((s, i) => (
              <div key={i} className="flex items-center justify-between p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
                <div className="flex items-center gap-3">
                  <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: s.current ? "var(--success-subtle)" : "var(--bg-inset)" }}>
                    <Shield className="w-4 h-4" style={{ color: s.current ? "var(--success)" : "var(--text-dim)" }} />
                  </div>
                  <div>
                    <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{s.device}</p>
                    <p className="text-[10px] font-mono" style={{ color: "var(--text-dim)" }}>{s.ip} &middot; {s.time}</p>
                  </div>
                </div>
                {!s.current && <button className="btn btn-xs btn-ghost" style={{ color: "var(--danger)" }}>Revoke</button>}
              </div>
            ))}
          </div>
        </Card>
      </div>

      <Card>
        <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Security Policies</h3>
        <div className="space-y-3">
          {[
            { icon: Lock, label: "IP Allowlist", desc: "Restrict dashboard access to specific IP addresses.", enabled: true },
            { icon: Shield, label: "Audit Logging", desc: "Record all workspace actions for compliance.", enabled: true },
            { icon: Eye, label: "Session Timeout", desc: "Auto-logout inactive sessions after 30 minutes.", enabled: false },
          ].map((item) => (
            <div key={item.label} className="flex items-center justify-between p-3 rounded-lg" style={{ border: "1px solid var(--border-subtle)" }}>
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: "var(--primary-subtle)" }}>
                  <item.icon className="w-4 h-4" style={{ color: "var(--primary)" }} />
                </div>
                <div>
                  <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{item.label}</p>
                  <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>{item.desc}</p>
                </div>
              </div>
              <Toggle checked={item.enabled} onChange={() => {}} />
            </div>
          ))}

        </div>
      </Card>

      {/* Notification Preferences — nested in Security */}
      <Card>
        <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Notification Preferences</h3>
        <div className="space-y-3">
          {[
            { label: "Critical vulnerabilities", desc: "Immediate notification for critical findings", checked: true },
            { label: "Scan completions", desc: "Notify when scans finish", checked: true },
            { label: "Weekly security reports", desc: "Weekly summary of security posture", checked: true },
            { label: "Team activity", desc: "When team members take actions", checked: false },
          ].map((item, i) => (
            <div key={item.label} className="flex items-center justify-between p-3 rounded-lg transition-colors" style={{ border: "1px solid var(--border-subtle)" }}
              onMouseEnter={e => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
              onMouseLeave={e => { e.currentTarget.style.background = "transparent"; }}
            >
              <div>
                <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{item.label}</p>
                <p className="text-[11px]" style={{ color: "var(--text-dim)" }}>{item.desc}</p>
              </div>
              <Toggle checked={item.checked} onChange={() => {}} />
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <h3 className="text-[13px] font-semibold mb-3" style={{ color: "var(--text-primary)" }}>Digest Frequency</h3>
        <div className="flex gap-2">
          {["Real-time", "Hourly", "Daily", "Weekly"].map((freq) => (
            <button key={freq}
              className="px-3 py-1.5 rounded-lg text-[11px] font-medium transition-all"
              style={{
                background: freq === "Real-time" ? "var(--primary)" : "var(--bg-inset)",
                color: freq === "Real-time" ? "#fff" : "var(--text-muted)",
                border: `1px solid ${freq === "Real-time" ? "var(--primary)" : "var(--border)"}`,
              }}
            >
              {freq}
            </button>
          ))}
        </div>
      </Card>
    </Section>
  );
}

/* ── MAIN PAGE ───────────────────────────────────────────────── */
export default function SettingsPage() {
  const [activeSection, setActiveSection] = useState("general");

  return (
    <div className="flex gap-8">
      {/* Settings Sidebar */}
      <div className="hidden lg:block w-[240px] shrink-0">
        <div className="sticky top-0">
          <div className="mb-5">
            <h1 className="text-[18px] font-bold" style={{ color: "var(--text-primary)" }}>Settings</h1>
            <p className="text-[12px] mt-0.5" style={{ color: "var(--text-muted)" }}>Manage workspace</p>
          </div>
          <SettingsSidebar sections={SIDEBAR_SECTIONS} activeSection={activeSection} onSectionChange={setActiveSection} />
        </div>
      </div>

      {/* Mobile tab selector */}
      <div className="lg:hidden w-full mb-2">
        <h1 className="text-[18px] font-bold mb-3" style={{ color: "var(--text-primary)" }}>Settings</h1>
        <div className="flex gap-1 overflow-x-auto pb-2" style={{ scrollbarWidth: "none" }}>
          {SIDEBAR_SECTIONS.flatMap(g => g.items).map(item => (
            <button key={item.key} onClick={() => setActiveSection(item.key)}
              className="shrink-0 px-3 py-1.5 rounded-lg text-[11px] font-medium transition-all"
              style={{
                background: activeSection === item.key ? "var(--primary)" : "var(--bg-inset)",
                color: activeSection === item.key ? "#fff" : "var(--text-muted)",
              }}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      {/* Content */}
      <div className="flex-1 min-w-0" style={{ maxWidth: 800 }}>
        {activeSection === "general" && <GeneralSection />}
        {activeSection === "team" && <TeamSection />}
        {activeSection === "projects" && <ProjectsSection />}
        {activeSection === "scan-config" && <ScanConfigSection />}
        {activeSection === "integrations" && <IntegrationsSection />}
        {activeSection === "api-keys" && <APIKeysSection />}
        {activeSection === "security" && <SecuritySection />}
        {activeSection === "billing" && <BillingSection />}
      </div>
    </div>
  );
}
