'use client';

import { useState, useRef, useEffect } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Search, Bell, Plus, ChevronDown,
  Settings, LogOut, User, Menu, Command,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import Link from "next/link";
import { ThemeSwitcher } from "@/app/components/dashboard/ThemeSwitcher";
import { CommandPalette } from "@/app/components/dashboard/CommandPalette";

export function TopNavbar({ onToggleMobile }: { onToggleMobile?: () => void }) {
  const { user, logout } = useAuth();
  const [showNotifications, setShowNotifications] = useState(false);
  const [showProfile, setShowProfile] = useState(false);
  const [showCommandPalette, setShowCommandPalette] = useState(false);
  const profileRef = useRef<HTMLDivElement>(null);
  const notifRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    function handleClickOutside(e: MouseEvent) {
      if (profileRef.current && !profileRef.current.contains(e.target as Node)) setShowProfile(false);
      if (notifRef.current && !notifRef.current.contains(e.target as Node)) setShowNotifications(false);
    }
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  useEffect(() => {
    function handleKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key === "k") {
        e.preventDefault();
        setShowCommandPalette((p) => !p);
      }
    }
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, []);

  const notifications = [
    { title: "Critical vulnerability detected", desc: "SQL injection on /api/users", time: "2m ago", color: "var(--danger)", unread: true },
    { title: "Scan completed", desc: "example.com finished — 0 critical", time: "15m ago", color: "var(--success)", unread: true },
    { title: "AI Agent alert", desc: "Lateral movement detected", time: "1h ago", color: "var(--warning)", unread: false },
    { title: "Team member joined", desc: "sarah@company.com accepted invite", time: "3h ago", color: "var(--info)", unread: false },
  ];

  const unreadCount = notifications.filter((n) => n.unread).length;

  return (
    <>
      <header
        className="shrink-0 z-30 flex items-center gap-4 px-4 sm:px-6 lg:px-8"
        style={{
          height: "var(--navbar-height)",
          background: "var(--bg-surface)",
          borderBottom: "1px solid var(--border)",
        }}
      >
        {/* Mobile menu toggle */}
        {onToggleMobile && (
          <button
            onClick={onToggleMobile}
            className="lg:hidden p-2 rounded-lg transition-colors"
            style={{ color: "var(--text-muted)" }}
            onMouseEnter={(e) => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
            onMouseLeave={(e) => { e.currentTarget.style.background = "transparent"; }}
            aria-label="Toggle menu"
          >
            <Menu className="w-5 h-5" />
          </button>
        )}

        {/* Left: Search */}
        <div className="flex-1 min-w-0 max-w-md">
          <div
            className="flex items-center gap-2 px-3 py-2 rounded-lg cursor-pointer transition-all"
            style={{ background: "var(--bg-inset)", border: "1px solid var(--border)" }}
            onClick={() => setShowCommandPalette(true)}
          >
            <Search className="w-4 h-4 shrink-0" style={{ color: "var(--text-dim)" }} />
            <span className="text-[13px] hidden sm:inline truncate" style={{ color: "var(--text-dim)" }}>
              Search anything...
            </span>
            <div className="ml-auto flex items-center gap-0.5 shrink-0">
              <kbd
                className="text-[10px] font-mono px-1.5 py-0.5 rounded hidden sm:inline-flex items-center gap-0.5"
                style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", color: "var(--text-dim)" }}
              >
                <Command className="w-2.5 h-2.5" />
              </kbd>
              <kbd
                className="text-[10px] font-mono px-1.5 py-0.5 rounded hidden sm:inline"
                style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", color: "var(--text-dim)" }}
              >
                K
              </kbd>
            </div>
          </div>
        </div>

        {/* Right: Actions */}
        <div className="flex items-center gap-2 shrink-0">
          {/* Quick create */}
          <Link href="/dashboard/scans" className="btn btn-primary btn-sm hidden sm:inline-flex">
            <Plus className="w-3.5 h-3.5" />
            <span className="hidden md:inline">New Scan</span>
          </Link>

          <div className="w-px h-5 hidden sm:block" style={{ background: "var(--border)" }} />

          {/* Theme Switcher */}
          <ThemeSwitcher />

          <div className="w-px h-5 hidden sm:block" style={{ background: "var(--border)" }} />

          {/* Notifications */}
          <div ref={notifRef} className="relative">
            <button
              onClick={() => setShowNotifications(!showNotifications)}
              className="relative p-2 rounded-lg transition-colors"
              style={{ color: "var(--text-muted)" }}
              onMouseEnter={(e) => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
              onMouseLeave={(e) => { e.currentTarget.style.background = "transparent"; }}
            >
              <Bell className="w-[18px] h-[18px]" />
              {unreadCount > 0 && (
                <span
                  className="absolute -top-0.5 -right-0.5 w-4 h-4 rounded-full flex items-center justify-center text-[9px] font-bold text-white"
                  style={{ background: "var(--danger)" }}
                >
                  {unreadCount}
                </span>
              )}
            </button>

            <AnimatePresence>
              {showNotifications && (
                <motion.div
                  initial={{ opacity: 0, y: 4, scale: 0.98 }}
                  animate={{ opacity: 1, y: 0, scale: 1 }}
                  exit={{ opacity: 0, y: 4, scale: 0.98 }}
                  transition={{ duration: 0.15 }}
                  className="absolute right-0 top-full mt-2 w-80 rounded-xl overflow-hidden"
                  style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", boxShadow: "var(--shadow-lg)" }}
                >
                  <div className="flex items-center justify-between px-4 py-3" style={{ borderBottom: "1px solid var(--border)" }}>
                    <span className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>Notifications</span>
                    <button className="text-[11px] font-medium" style={{ color: "var(--primary)" }}>
                      Mark all read
                    </button>
                  </div>
                  <div className="max-h-80 overflow-y-auto">
                    {notifications.map((n, i) => (
                      <div
                        key={i}
                        className="flex items-start gap-3 px-4 py-3 transition-colors cursor-pointer"
                        style={{ borderBottom: "1px solid var(--border-subtle)" }}
                        onMouseEnter={(e) => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
                        onMouseLeave={(e) => { e.currentTarget.style.background = "transparent"; }}
                      >
                        <div
                          className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0 mt-0.5"
                          style={{ background: `color-mix(in srgb, ${n.color} 8%, transparent)`, border: `1px solid color-mix(in srgb, ${n.color} 15%, transparent)` }}
                        >
                          <Bell className="w-3.5 h-3.5" style={{ color: n.color }} />
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2">
                            <p className="text-[12px] font-medium truncate" style={{ color: "var(--text-primary)" }}>
                              {n.title}
                            </p>
                            {n.unread && (
                              <span className="w-1.5 h-1.5 rounded-full shrink-0" style={{ background: "var(--primary)" }} />
                            )}
                          </div>
                          <p className="text-[11px] truncate" style={{ color: "var(--text-muted)" }}>
                            {n.desc}
                          </p>
                          <p className="text-[10px] mt-0.5" style={{ color: "var(--text-dim)" }}>
                            {n.time}
                          </p>
                        </div>
                      </div>
                    ))}
                  </div>
                  <div className="px-4 py-2.5 text-center" style={{ borderTop: "1px solid var(--border)" }}>
                    <Link href="/dashboard/notifications" className="text-[12px] font-medium" style={{ color: "var(--primary)" }} onClick={() => setShowNotifications(false)}>
                      View all notifications
                    </Link>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>

          <div className="w-px h-5 hidden sm:block" style={{ background: "var(--border)" }} />

          {/* Profile dropdown */}
          <div ref={profileRef} className="relative">
            <button
              onClick={() => setShowProfile(!showProfile)}
              className="flex items-center gap-2 px-2 py-1.5 rounded-lg transition-colors"
            >
              <div
                className="w-8 h-8 rounded-lg flex items-center justify-center text-[11px] font-bold text-white shrink-0"
                style={{ background: "linear-gradient(135deg, var(--primary), var(--purple))" }}
              >
                {(user?.displayName?.[0] ?? user?.email?.[0] ?? "A").toUpperCase()}
              </div>
              <div className="hidden md:block text-left">
                <p className="text-[12px] font-medium leading-tight" style={{ color: "var(--text-primary)" }}>
                  {user?.displayName || "User"}
                </p>
                <p className="text-[10px] leading-tight" style={{ color: "var(--text-dim)" }}>
                  Pro Plan
                </p>
              </div>
              <ChevronDown className="w-3 h-3 hidden md:block" style={{ color: "var(--text-dim)" }} />
            </button>

            <AnimatePresence>
              {showProfile && (
                <motion.div
                  initial={{ opacity: 0, y: 4, scale: 0.98 }}
                  animate={{ opacity: 1, y: 0, scale: 1 }}
                  exit={{ opacity: 0, y: 4, scale: 0.98 }}
                  transition={{ duration: 0.15 }}
                  className="absolute right-0 top-full mt-2 w-56 rounded-xl overflow-hidden"
                  style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", boxShadow: "var(--shadow-lg)" }}
                >
                  <div className="px-3 py-2.5" style={{ borderBottom: "1px solid var(--border)" }}>
                    <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>
                      {user?.displayName || "User"}
                    </p>
                    <p className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                      {user?.email}
                    </p>
                  </div>
                  {[
                    { icon: User, label: "Profile", href: "/dashboard/profile" },
                    { icon: Settings, label: "Settings", href: "/dashboard/settings" },
                  ].map((item) => (
                    <Link
                      key={item.label}
                      href={item.href}
                      className="flex items-center gap-2.5 w-full px-3 py-2 text-[12px] font-medium transition-colors"
                      style={{ color: "var(--text-secondary)" }}
                      onClick={() => setShowProfile(false)}
                      onMouseEnter={(e) => { e.currentTarget.style.background = "var(--bg-card-hover)"; }}
                      onMouseLeave={(e) => { e.currentTarget.style.background = "transparent"; }}
                    >
                      <item.icon className="w-3.5 h-3.5" />
                      {item.label}
                    </Link>
                  ))}
                  <div style={{ borderTop: "1px solid var(--border)" }}>
                    <button
                      onClick={logout}
                      className="flex items-center gap-2.5 w-full px-3 py-2 text-[12px] font-medium transition-colors"
                      style={{ color: "var(--danger)" }}
                      onMouseEnter={(e) => { e.currentTarget.style.background = "var(--danger-subtle)"; }}
                      onMouseLeave={(e) => { e.currentTarget.style.background = "transparent"; }}
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      Sign out
                    </button>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        </div>
      </header>

      {/* Command Palette */}
      <CommandPalette
        open={showCommandPalette}
        onClose={() => setShowCommandPalette(false)}
      />
    </>
  );
}
