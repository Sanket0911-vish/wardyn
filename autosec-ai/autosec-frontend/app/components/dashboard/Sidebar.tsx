'use client';

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  LayoutDashboard, ScanSearch, BarChart3, FileText, Bell,
  CreditCard, Settings, User, LogOut, ChevronLeft, ChevronRight,
  Search, Command,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import { WardynLogo } from "@/app/components/brand/Logo";

const navigation = [
  { icon: LayoutDashboard, label: "Dashboard", href: "/dashboard" },
  { icon: ScanSearch, label: "Scans", href: "/dashboard/scans" },
  { icon: BarChart3, label: "Analytics", href: "/dashboard/analytics" },
  { icon: FileText, label: "Reports", href: "/dashboard/reports" },
  { icon: Bell, label: "Notifications", href: "/dashboard/notifications", badge: 2 },
  { divider: true },
  { icon: CreditCard, label: "Billing", href: "/dashboard/billing" },
  { icon: Settings, label: "Settings", href: "/dashboard/settings" },
  { icon: User, label: "Profile", href: "/dashboard/profile" },
] as const;

interface SidebarProps {
  collapsed: boolean;
  onToggle: () => void;
}

export function Sidebar({ collapsed, onToggle }: SidebarProps) {
  const { user, logout } = useAuth();
  const pathname = usePathname();

  return (
    <aside
      className="sidebar h-full flex flex-col"
      style={{ width: "100%" }}
    >
      {/* Logo */}
      <div
        className="flex items-center shrink-0 px-5"
        style={{ height: "var(--navbar-height)", borderBottom: "1px solid var(--border)" }}
      >
        <Link href="/dashboard" className="flex items-center gap-3 no-underline shrink-0">
          <WardynLogo variant="icon" size={28} theme="auto" />
          {!collapsed && (
            <span className="text-[16px] font-bold tracking-tight whitespace-nowrap" style={{ color: "var(--text-primary)" }}>
              Wardyn
            </span>
          )}
        </Link>

        <button
          onClick={onToggle}
          className={`ml-auto p-2 rounded-lg transition-colors shrink-0 ${collapsed ? "hidden" : ""}`}
          style={{ color: "var(--text-dim)" }}
          onMouseEnter={(e) => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
          onMouseLeave={(e) => { e.currentTarget.style.background = "transparent"; }}
          aria-label="Collapse sidebar"
        >
          <ChevronLeft className="w-4 h-4" />
        </button>
        {collapsed && (
          <button
            onClick={onToggle}
            className="absolute -right-3 top-5 z-50 w-6 h-6 rounded-full flex items-center justify-center transition-colors"
            style={{ background: "var(--primary)", color: "#fff", boxShadow: "var(--shadow-sm)" }}
            aria-label="Expand sidebar"
          >
            <ChevronRight className="w-3 h-3" />
          </button>
        )}
      </div>

      {/* Search */}
      {!collapsed && (
        <div className="px-4 pt-4 pb-2 shrink-0">
          <div
            className="flex items-center gap-2 px-3 py-2 rounded-lg cursor-pointer transition-colors"
            style={{ background: "var(--bg-inset)", border: "1px solid var(--border)" }}
            onClick={() => {
              document.dispatchEvent(new KeyboardEvent("keydown", { key: "k", metaKey: true }));
            }}
          >
            <Search className="w-4 h-4 shrink-0" style={{ color: "var(--text-dim)" }} />
            <span className="text-[13px] flex-1 min-w-0 truncate" style={{ color: "var(--text-dim)" }}>
              Search...
            </span>
            <div className="flex items-center gap-0.5 shrink-0">
              <kbd
                className="text-[10px] font-mono px-1.5 py-0.5 rounded"
                style={{ background: "var(--border)", color: "var(--text-dim)" }}
              >
                <Command className="w-2.5 h-2.5 inline" />
              </kbd>
              <kbd
                className="text-[10px] font-mono px-1.5 py-0.5 rounded"
                style={{ background: "var(--border)", color: "var(--text-dim)" }}
              >
                K
              </kbd>
            </div>
          </div>
        </div>
      )}

      {/* Navigation */}
      <nav className="flex-1 min-h-0 overflow-y-auto px-3 py-2" style={{ scrollbarWidth: "thin" }}>
        {navigation.map((item, i) => {
          if ("divider" in item) {
            return (
              <div
                key={`div-${i}`}
                className="my-3 mx-2"
                style={{ height: 1, background: "var(--border)" }}
              />
            );
          }

          const href = (item as { href: string }).href;
          const Icon = (item as { icon: any }).icon;
          const label = (item as { label: string }).label;
          const badge = (item as { badge?: number }).badge;
          const isActive = href === "/dashboard" ? pathname === "/dashboard" : pathname.startsWith(href);

          return (
            <Link
              key={href}
              href={href}
              className={`sidebar-nav-item mb-0.5 ${isActive ? "active" : ""}`}
              title={collapsed ? label : undefined}
              style={{ justifyContent: collapsed ? "center" : "flex-start" }}
            >
              <Icon className="w-[18px] h-[18px] shrink-0" />
              {!collapsed && (
                <>
                  <span className="flex-1 min-w-0 truncate">{label}</span>
                  {badge !== undefined && badge > 0 && (
                    <span
                      className="w-5 h-5 rounded-full flex items-center justify-center text-[10px] font-bold text-white shrink-0"
                      style={{ background: "var(--danger)" }}
                    >
                      {badge}
                    </span>
                  )}
                </>
              )}
            </Link>
          );
        })}
      </nav>

      {/* User card */}
      <div className="shrink-0 px-3 py-3" style={{ borderTop: "1px solid var(--border)" }}>
        {!collapsed && user ? (
          <div
            className="flex items-center gap-3 px-3 py-2.5 rounded-xl transition-colors cursor-pointer"
            style={{ background: "var(--bg-inset)" }}
            onMouseEnter={(e) => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
            onMouseLeave={(e) => { e.currentTarget.style.background = "var(--bg-inset)"; }}
          >
            <div
              className="w-8 h-8 rounded-lg flex items-center justify-center text-[11px] font-bold text-white shrink-0"
              style={{ background: "linear-gradient(135deg, var(--primary), var(--purple))" }}
            >
              {(user.displayName?.[0] ?? user.email?.[0] ?? "A").toUpperCase()}
            </div>
            <div className="flex-1 min-w-0">
              <p className="text-[13px] font-medium truncate" style={{ color: "var(--text-primary)" }}>
                {user.displayName || user.email?.split("@")[0] || "User"}
              </p>
              <p className="text-[11px] truncate" style={{ color: "var(--text-muted)" }}>
                {user.email}
              </p>
            </div>
            <button
              onClick={(e) => {
                e.preventDefault();
                logout();
              }}
              className="p-1.5 rounded transition-colors shrink-0"
              style={{ color: "var(--text-dim)" }}
              onMouseEnter={(e) => { e.currentTarget.style.background = "var(--danger-subtle)"; e.currentTarget.style.color = "var(--danger)"; }}
              onMouseLeave={(e) => { e.currentTarget.style.background = "transparent"; e.currentTarget.style.color = "var(--text-dim)"; }}
              title="Sign out"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        ) : collapsed ? (
          <button
            onClick={logout}
            className="flex items-center justify-center w-full p-2 rounded-lg transition-colors"
            style={{ color: "var(--text-dim)" }}
            onMouseEnter={(e) => { e.currentTarget.style.background = "var(--danger-subtle)"; e.currentTarget.style.color = "var(--danger)"; }}
            onMouseLeave={(e) => { e.currentTarget.style.background = "transparent"; e.currentTarget.style.color = "var(--text-dim)"; }}
            title="Sign out"
          >
            <LogOut className="w-4 h-4" />
          </button>
        ) : null}
      </div>
    </aside>
  );
}
