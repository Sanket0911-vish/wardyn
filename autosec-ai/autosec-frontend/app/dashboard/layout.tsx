"use client";

import { useCallback, useEffect, useRef, useState, type CSSProperties } from "react";
import { usePathname, useRouter } from "next/navigation";
import { useAuth } from "@/contexts/auth-context";
import { Sidebar } from "@/app/components/dashboard/Sidebar";
import { TopNavbar } from "@/app/components/dashboard/TopNavbar";
import { LoadingState } from "@/app/components/dashboard/ui";

const SIDEBAR_STORAGE_KEY = "wardyn-sidebar-collapsed";

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  const pathname = usePathname();
  const router = useRouter();
  const mainRef = useRef<HTMLElement>(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [sidebarReady, setSidebarReady] = useState(false);

  useEffect(() => {
    try {
      setSidebarCollapsed(localStorage.getItem(SIDEBAR_STORAGE_KEY) === "1");
    } catch {
      // Ignore storage errors; default expanded.
    }
    setSidebarReady(true);
  }, []);

  const toggleSidebar = useCallback(() => {
    setSidebarCollapsed((value) => {
      const next = !value;
      try {
        localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? "1" : "0");
      } catch {
        // Ignore storage errors.
      }
      return next;
    });
  }, []);
  const closeMobile = useCallback(() => setMobileOpen(false), []);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  useEffect(() => {
    const media = window.matchMedia("(min-width: 1024px)");
    const handler = () => {
      if (media.matches) setMobileOpen(false);
    };
    handler();
    media.addEventListener("change", handler);
    return () => media.removeEventListener("change", handler);
  }, []);

  useEffect(() => {
    if (!mobileOpen) return;
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMobileOpen(false);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = previous;
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [mobileOpen]);

  useEffect(() => {
    if (!loading && !user) router.replace("/login");
  }, [loading, router, user]);

  const shellStyle = {
    "--app-sidebar-width": sidebarCollapsed ? "var(--sidebar-collapsed)" : "var(--sidebar-width)",
  } as CSSProperties;

  if (loading || (!user && sidebarReady)) {
    return (
      <div className="dashboard-app grid h-dvh place-items-center" style={shellStyle}>
        <LoadingState label="Preparing secure workspace" compact />
      </div>
    );
  }

  if (!user) return null;

  return (
    <div className="dashboard-app flex h-dvh overflow-hidden" style={shellStyle}>
      {mobileOpen && (
        <button
          type="button"
          aria-label="Close navigation overlay"
          className="fixed inset-0 z-40 bg-[var(--bg-overlay)] lg:hidden"
          onClick={closeMobile}
        />
      )}

      <div
        id="dashboard-mobile-sidebar"
        className={`fixed inset-y-0 left-0 z-50 w-[var(--sidebar-width)] max-w-[calc(100vw-1rem)] transition-all duration-200 ease-in-out motion-reduce:transition-none lg:z-40 lg:w-[var(--app-sidebar-width)] lg:max-w-none lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <Sidebar
          collapsed={sidebarCollapsed}
          mobileOpen={mobileOpen}
          onToggle={toggleSidebar}
          onCloseMobile={closeMobile}
        />
      </div>

      <div className="dashboard-shell-content flex min-w-0 flex-1 flex-col transition-[margin] duration-200 motion-reduce:transition-none lg:ml-[var(--app-sidebar-width)]">
        <TopNavbar onToggleMobile={() => setMobileOpen(true)} mobileOpen={mobileOpen} />
        <main ref={mainRef} className="relative flex-1 overflow-y-auto app-scroll" tabIndex={-1}>
          <div className="pointer-events-none absolute inset-0 app-grid opacity-40" />
          <div className="relative mx-auto w-full max-w-[1600px] px-4 py-5 sm:px-6 sm:py-6 lg:px-8 lg:py-8">
            <div className="app-page">{children}</div>
          </div>
        </main>
      </div>
    </div>
  );
}
