"use client";

import { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  ChevronDown,
  Command,
  LogOut,
  Menu,
  Plus,
  Search,
  Settings2,
  ShieldCheck,
  User,
} from "lucide-react";
import Link from "next/link";
import { useAuth } from "@/contexts/auth-context";
import { ThemeSwitcher } from "@/app/components/dashboard/ThemeSwitcher";
import { CommandPalette } from "@/app/components/dashboard/CommandPalette";

export function TopNavbar({
  onToggleMobile,
  mobileOpen = false,
}: {
  onToggleMobile?: () => void;
  mobileOpen?: boolean;
}) {
  const { user, logout } = useAuth();
  const [showProfile, setShowProfile] = useState(false);
  const [showCommandPalette, setShowCommandPalette] = useState(false);
  const profileRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    function handleClickOutside(event: MouseEvent) {
      if (profileRef.current && !profileRef.current.contains(event.target as Node))
        setShowProfile(false);
    }
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setShowCommandPalette((open) => !open);
      }
      if (event.key === "Escape") setShowProfile(false);
    }
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, []);

  return (
    <>
      <header
        className="sticky top-0 z-30 flex h-[var(--navbar-height)] shrink-0 items-center gap-3 px-4 sm:px-6 lg:px-8"
        style={{
          background: "color-mix(in srgb, var(--bg-surface) 92%, transparent)",
          borderBottom: "1px solid var(--border)",
          backdropFilter: "blur(12px)",
        }}
      >
        {onToggleMobile && (
          <button
            onClick={onToggleMobile}
            className="rounded-lg p-2 text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-card-hover)] hover:text-[var(--text-primary)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--primary)] lg:hidden"
            aria-label={mobileOpen ? "Close navigation" : "Open navigation"}
            aria-expanded={mobileOpen}
            aria-controls="dashboard-mobile-sidebar"
          >
            <Menu className="h-5 w-5" aria-hidden="true" />
          </button>
        )}

        <button
          onClick={() => setShowCommandPalette(true)}
          className="group flex min-w-0 max-w-md flex-1 items-center gap-2.5 rounded-xl px-3 py-2 transition-colors"
          style={{ background: "var(--bg-inset)", border: "1px solid var(--border)" }}
          aria-label="Open command palette"
        >
          <Search className="w-4 h-4 shrink-0" style={{ color: "var(--text-dim)" }} />
          <span
            className="hidden flex-1 truncate text-left text-[12px] sm:block"
            style={{ color: "var(--text-dim)" }}
          >
            Search scans, findings, or actions…
          </span>
          <span className="ml-auto hidden items-center gap-0.5 sm:flex">
            <kbd
              className="flex items-center rounded px-1.5 py-0.5 font-mono text-[10px]"
              style={{
                background: "var(--bg-surface)",
                border: "1px solid var(--border)",
                color: "var(--text-dim)",
              }}
            >
              <Command className="mr-0.5 w-2.5 h-2.5" />K
            </kbd>
          </span>
        </button>

        <div className="ml-auto flex shrink-0 items-center gap-2">
          <div
            className="hidden items-center gap-1.5 rounded-lg px-2.5 py-1.5 xl:flex"
            style={{
              background: "var(--success-subtle)",
              border: "1px solid var(--success-strong)",
            }}
          >
            <ShieldCheck className="w-3.5 h-3.5" style={{ color: "var(--success)" }} />
            <span className="text-[11px] font-medium" style={{ color: "var(--success)" }}>
              Secure workspace
            </span>
          </div>

          <Link href="/dashboard/scans/new" className="btn btn-primary btn-sm">
            <Plus className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">New Scan</span>
          </Link>

          <div className="hidden h-5 w-px sm:block" style={{ background: "var(--border)" }} />
          <ThemeSwitcher />

          <div ref={profileRef} className="relative">
            <button
              onClick={() => setShowProfile((open) => !open)}
              className="flex items-center gap-2 rounded-lg px-1.5 py-1 transition-colors hover:bg-[var(--bg-card-hover)]"
              aria-haspopup="menu"
              aria-expanded={showProfile}
            >
              <span
                className="grid h-8 w-8 place-items-center rounded-lg text-[11px] font-semibold"
                style={{
                  background: "var(--bg-elevated)",
                  border: "1px solid var(--border)",
                  color: "var(--primary)",
                }}
              >
                {(user?.displayName?.[0] ?? user?.email?.[0] ?? "A").toUpperCase()}
              </span>
              <ChevronDown
                className="hidden w-3 h-3 sm:block"
                style={{ color: "var(--text-dim)" }}
              />
            </button>

            <AnimatePresence>
              {showProfile && (
                <motion.div
                  initial={{ opacity: 0, y: 4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: 4 }}
                  transition={{ duration: 0.12 }}
                  role="menu"
                  className="absolute right-0 top-full mt-2 w-60 overflow-hidden rounded-xl"
                  style={{
                    background: "var(--bg-elevated)",
                    border: "1px solid var(--border)",
                    boxShadow: "var(--shadow-lg)",
                  }}
                >
                  <div className="px-3 py-3" style={{ borderBottom: "1px solid var(--border)" }}>
                    <p
                      className="truncate text-[12px] font-medium"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {user?.displayName || "Security user"}
                    </p>
                    <p className="truncate text-[11px]" style={{ color: "var(--text-dim)" }}>
                      {user?.email}
                    </p>
                  </div>
                  <Link
                    href="/dashboard/profile"
                    role="menuitem"
                    onClick={() => setShowProfile(false)}
                    className="flex items-center gap-2.5 px-3 py-2 text-[12px] transition-colors hover:bg-[var(--bg-card-hover)]"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <User className="w-3.5 h-3.5" /> Profile
                  </Link>
                  <Link
                    href="/dashboard/settings"
                    role="menuitem"
                    onClick={() => setShowProfile(false)}
                    className="flex items-center gap-2.5 px-3 py-2 text-[12px] transition-colors hover:bg-[var(--bg-card-hover)]"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <Settings2 className="w-3.5 h-3.5" /> Settings
                  </Link>
                  <button
                    role="menuitem"
                    onClick={logout}
                    className="flex w-full items-center gap-2.5 px-3 py-2 text-left text-[12px] transition-colors hover:bg-[var(--danger-subtle)]"
                    style={{ color: "var(--danger)", borderTop: "1px solid var(--border)" }}
                  >
                    <LogOut className="w-3.5 h-3.5" /> Sign out
                  </button>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        </div>
      </header>

      <CommandPalette open={showCommandPalette} onClose={() => setShowCommandPalette(false)} />
    </>
  );
}
