'use client';

import { useState, useCallback, useEffect } from "react";
import { useAuth } from "@/contexts/auth-context";
import { useTheme } from "@/contexts/theme-context";
import { Sidebar } from "@/app/components/dashboard/Sidebar";
import { TopNavbar } from "@/app/components/dashboard/TopNavbar";

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  const { resolved } = useTheme();
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const toggleSidebar = useCallback(() => setSidebarCollapsed((p) => !p), []);
  const toggleMobile = useCallback(() => setMobileOpen((p) => !p), []);

  useEffect(() => {
    const mq = window.matchMedia("(min-width: 1024px)");
    const handler = (e: MediaQueryListEvent | MediaQueryList) => {
      if (e.matches) setMobileOpen(false);
    };
    mq.addEventListener("change", handler);
    return () => mq.removeEventListener("change", handler);
  }, []);

  if (loading) {
    return (
      <div className="h-screen flex items-center justify-center" style={{ background: "var(--bg-body)" }}>
        <div className="skeleton" style={{ width: 40, height: 40, borderRadius: "50%" }} />
      </div>
    );
  }

  if (!user) {
    if (typeof window !== "undefined") window.location.href = "/login";
    return null;
  }

  const sidebarWidth = sidebarCollapsed ? "var(--sidebar-collapsed)" : "var(--sidebar-width)";

  return (
    <div className="h-screen overflow-hidden flex" style={{ background: "var(--bg-body)" }}>
      {/* Mobile overlay */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 lg:hidden"
          style={{ background: "var(--bg-overlay)" }}
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Sidebar */}
      <div
        className="fixed top-0 left-0 z-50 h-screen flex-shrink-0 transition-[width] duration-300 ease-in-out lg:z-40"
        style={{ width: sidebarWidth }}
      >
        <Sidebar collapsed={sidebarCollapsed} onToggle={toggleSidebar} />
      </div>

      {/* Content area — offset by sidebar width */}
      <div
        className="flex-1 flex flex-col min-w-0 h-screen transition-[margin] duration-300 ease-in-out"
        style={{ marginLeft: sidebarWidth }}
      >
        {/* Top navbar — fixed height, no scroll */}
        <TopNavbar onToggleMobile={toggleMobile} />

        {/* Main scroll area — the only vertical scroll container */}
        <main className="flex-1 overflow-y-auto">
          <div className="p-6 lg:p-8" style={{ maxWidth: 1600 }}>
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
