"use client";

import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BarChart3,
  ChevronLeft,
  ChevronRight,
  FileText,
  FolderGit2,
  Layers3,
  LogOut,
  Radar,
  ScanSearch,
  Settings2,
  ShieldCheck,
  Sparkles,
  Target,
  Wrench,
  X,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import { WardynLogo } from "@/app/components/brand/Logo";

type NavItem = {
  label: string;
  href: string;
  icon: typeof Activity;
  group: "Assess" | "Analyze" | "Workspace";
  badge?: string;
};

const NAV: NavItem[] = [
  { label: "Overview", href: "/dashboard", icon: Activity, group: "Assess" },
  { label: "Scans", href: "/dashboard/scans", icon: ScanSearch, group: "Assess" },
  { label: "New Scan", href: "/dashboard/scans/new", icon: Radar, group: "Assess" },
  { label: "Targets", href: "/dashboard/targets", icon: FolderGit2, group: "Assess" },
  { label: "Findings", href: "/dashboard/findings", icon: ShieldCheck, group: "Analyze" },
  { label: "Evidence", href: "/dashboard/evidence", icon: Layers3, group: "Analyze" },
  { label: "AI Analysis", href: "/dashboard/ai", icon: Sparkles, group: "Analyze" },
  { label: "Analytics", href: "/dashboard/analytics", icon: BarChart3, group: "Analyze" },
  { label: "Reports", href: "/dashboard/reports", icon: FileText, group: "Analyze" },
  { label: "Remediation", href: "/dashboard/remediation", icon: Wrench, group: "Workspace" },
  { label: "Retests", href: "/dashboard/retests", icon: Target, group: "Workspace" },
  { label: "Settings", href: "/dashboard/settings", icon: Settings2, group: "Workspace" },
];

const GROUPS: NavItem["group"][] = ["Assess", "Analyze", "Workspace"];

function isActive(pathname: string, href: string) {
  if (href === "/dashboard") return pathname === "/dashboard";
  return pathname === href || pathname.startsWith(`${href}/`);
}

export function Sidebar({
  collapsed,
  mobileOpen,
  onToggle,
  onCloseMobile,
}: {
  collapsed: boolean;
  mobileOpen: boolean;
  onToggle: () => void;
  onCloseMobile: () => void;
}) {
  const { user, logout } = useAuth();
  const pathname = usePathname();
  const [tooltip, setTooltip] = useState<{ label: string; top: number; left: number } | null>(null);

  useEffect(() => {
    if (!collapsed) setTooltip(null);
  }, [collapsed]);

  const hideTooltip = () => setTooltip(null);

  const showTooltip = (element: HTMLElement, label: string) => {
    if (!collapsed || !window.matchMedia("(min-width: 1024px)").matches) return;
    const rect = element.getBoundingClientRect();
    const sidebarRight = element.closest(".sidebar")?.getBoundingClientRect().right ?? rect.right;
    setTooltip({ label, top: rect.top + rect.height / 2, left: sidebarRight + 8 });
  };

  return (
    <aside
      className="sidebar flex h-full w-full flex-col"
      aria-label="Primary navigation"
      aria-hidden={!mobileOpen ? undefined : false}
      data-collapsed={collapsed ? "true" : "false"}
    >
      <div
        className={`flex h-[var(--navbar-height)] shrink-0 items-center border-b border-[var(--border)] px-4 transition-[padding] duration-200 ${
          collapsed ? "lg:justify-center lg:px-0" : ""
        }`}
      >
        <Link
          href="/dashboard"
          className={`flex min-w-0 shrink-0 items-center gap-3 no-underline transition-all duration-200 ${
            collapsed ? "lg:w-0 lg:overflow-hidden lg:opacity-0 lg:pointer-events-none" : ""
          }`}
          onClick={onCloseMobile}
        >
          <WardynLogo variant="icon" size={30} theme="auto" />
          <div className="min-w-0">
            <p className="text-[15px] font-semibold leading-tight tracking-tight text-[var(--text-primary)]">
              Wardyn
            </p>
            <p className="app-kicker mt-0.5">Security Platform</p>
          </div>
        </Link>
        <button
          onClick={onToggle}
          className={`hidden rounded-lg p-2 text-[var(--text-muted)] transition-all duration-200 hover:bg-[var(--bg-card-hover)] hover:text-[var(--text-primary)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)] lg:block ${
            collapsed ? "" : "ml-auto"
          }`}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          aria-expanded={!collapsed}
          title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
        </button>
        <button
          onClick={onCloseMobile}
          className="ml-auto rounded-lg p-2 text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-card-hover)] hover:text-[var(--text-primary)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)] lg:hidden"
          aria-label="Close navigation"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto px-3 py-4 app-scroll" onScroll={hideTooltip}>
        {GROUPS.map((group) => (
          <div key={group} className="mb-5">
            <p
              className={`app-kicker mb-2 max-h-4 overflow-hidden px-3 opacity-100 transition-all duration-200 ${
                collapsed ? "lg:mb-0 lg:max-h-0 lg:opacity-0" : ""
              }`}
            >
              {group}
            </p>
            <div className="space-y-0.5">
              {NAV.filter((item) => item.group === group).map((item) => {
                const Icon = item.icon;
                const active = isActive(pathname, item.href);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={() => {
                      hideTooltip();
                      onCloseMobile();
                    }}
                    onMouseEnter={(event) => showTooltip(event.currentTarget, item.label)}
                    onMouseLeave={hideTooltip}
                    onFocus={(event) => showTooltip(event.currentTarget, item.label)}
                    onBlur={hideTooltip}
                    aria-current={active ? "page" : undefined}
                    className={`sidebar-nav-item ${active ? "active" : ""}`}
                  >
                    <span className="sidebar-nav-icon" aria-hidden="true">
                      <Icon className="h-[17px] w-[17px]" />
                    </span>
                    <span
                      className={`ml-2.5 min-w-0 max-w-full flex-1 truncate opacity-100 transition-all duration-200 ${
                        collapsed ? "lg:ml-0 lg:max-w-0 lg:opacity-0" : ""
                      }`}
                    >
                      {item.label}
                    </span>
                  </Link>
                );
              })}
            </div>
          </div>
        ))}
      </div>

      <div className="shrink-0 border-t border-[var(--border)] p-3">
        <div
          className={`flex min-h-[52px] items-center gap-3 rounded-xl border border-[var(--border)] bg-[var(--bg-inset)] px-3 py-2.5 transition-all duration-200 ${
            collapsed
              ? "lg:justify-center lg:border-transparent lg:bg-transparent lg:px-0 lg:py-0"
              : ""
          }`}
        >
          <div
            className={`grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-[var(--gradient-primary)] text-[11px] font-semibold text-[var(--text-on-primary)] transition-all duration-200 ${
              collapsed ? "lg:w-0 lg:overflow-hidden lg:opacity-0" : ""
            }`}
          >
            {(user?.displayName?.[0] ?? user?.email?.[0] ?? "A").toUpperCase()}
          </div>
          <div
            className={`min-w-0 flex-1 overflow-hidden transition-all duration-200 ${
              collapsed ? "lg:max-w-0 lg:opacity-0" : ""
            }`}
          >
            <p className="truncate text-[12px] font-medium text-[var(--text-primary)]">
              {user?.displayName || "Security user"}
            </p>
            <p className="truncate text-[10px] text-[var(--text-muted)]">{user?.email}</p>
          </div>
          <button
            onClick={logout}
            className={`rounded p-1.5 text-[var(--text-muted)] transition-all duration-200 hover:bg-[var(--danger-subtle)] hover:text-[var(--danger)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)] ${
              collapsed ? "lg:mx-auto lg:p-2.5" : ""
            }`}
            aria-label="Sign out"
            title="Sign out"
          >
            <LogOut className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      </div>

      {tooltip &&
        typeof document !== "undefined" &&
        createPortal(
          <span
            role="tooltip"
            className="sidebar-tooltip pointer-events-none fixed z-[100] whitespace-nowrap rounded-lg border border-[var(--border)] bg-[var(--bg-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-primary)] shadow-[var(--shadow-lg)]"
            style={{ top: tooltip.top, left: tooltip.left }}
          >
            {tooltip.label}
          </span>,
          document.body,
        )}
    </aside>
  );
}
