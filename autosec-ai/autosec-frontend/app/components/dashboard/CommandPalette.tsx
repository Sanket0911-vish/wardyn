'use client';

import { useState, useEffect, useRef } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Search, Command, ArrowRight,
  LayoutDashboard, ScanSearch, BarChart3, FileText, Bell,
  CreditCard, Settings, User, Shield,
} from "lucide-react";
import Link from "next/link";

interface CommandItem {
  icon: any;
  label: string;
  href: string;
  shortcut?: string;
}

const commands: CommandItem[] = [
  { icon: LayoutDashboard, label: "Dashboard", href: "/dashboard", shortcut: "D" },
  { icon: ScanSearch, label: "Scans", href: "/dashboard/scans", shortcut: "S" },
  { icon: BarChart3, label: "Analytics", href: "/dashboard/analytics", shortcut: "A" },
  { icon: FileText, label: "Reports", href: "/dashboard/reports", shortcut: "R" },
  { icon: Bell, label: "Notifications", href: "/dashboard/notifications", shortcut: "N" },
  { icon: CreditCard, label: "Billing", href: "/dashboard/billing", shortcut: "B" },
  { icon: Settings, label: "Settings", href: "/dashboard/settings", shortcut: "," },
  { icon: User, label: "Profile", href: "/dashboard/profile", shortcut: "P" },
  { icon: Shield, label: "Security Status", href: "/dashboard/settings", shortcut: "X" },
];

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
}

export function CommandPalette({ open, onClose }: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const filtered = commands.filter((cmd) =>
    cmd.label.toLowerCase().includes(query.toLowerCase())
  );

  useEffect(() => {
    if (open) {
      setQuery("");
      setSelectedIndex(0);
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [open]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query]);

  useEffect(() => {
    function handleKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key === "k") {
        e.preventDefault();
        if (open) onClose();
        else onClose(); // Toggle handled by parent
      }

      if (!open) return;

      if (e.key === "Escape") {
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIndex((i) => Math.min(i + 1, filtered.length - 1));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIndex((i) => Math.max(i - 1, 0));
      } else if (e.key === "Enter" && filtered[selectedIndex]) {
        window.location.href = filtered[selectedIndex].href;
        onClose();
      }
    }

    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [open, filtered, selectedIndex, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 z-50 flex items-start justify-center pt-[15vh]"
          style={{ background: "var(--bg-overlay)", backdropFilter: "blur(4px)" }}
          onClick={onClose}
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: -8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: -8 }}
            className="w-full max-w-lg mx-4 rounded-xl overflow-hidden"
            style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", boxShadow: "var(--shadow-xl)" }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Search input */}
            <div className="flex items-center gap-3 px-4" style={{ borderBottom: "1px solid var(--border)" }}>
              <Command className="w-4 h-4 shrink-0" style={{ color: "var(--primary)" }} />
              <input
                ref={inputRef}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search pages, settings, actions..."
                className="flex-1 py-3 text-[14px] outline-none min-w-0"
                style={{ background: "transparent", color: "var(--text-primary)" }}
              />
              <kbd
                className="text-[10px] font-mono px-1.5 py-0.5 rounded shrink-0"
                style={{ background: "var(--bg-inset)", border: "1px solid var(--border)", color: "var(--text-dim)" }}
              >
                ESC
              </kbd>
            </div>

            {/* Results */}
            <div className="p-2 max-h-72 overflow-y-auto">
              {filtered.length === 0 ? (
                <div className="px-4 py-8 text-center">
                  <p className="text-[13px]" style={{ color: "var(--text-dim)" }}>
                    No results found for "{query}"
                  </p>
                </div>
              ) : (
                filtered.map((cmd, i) => {
                  const Icon = cmd.icon;
                  const isSelected = i === selectedIndex;
                  return (
                    <Link
                      key={cmd.label}
                      href={cmd.href}
                      className="flex items-center gap-2.5 w-full px-3 py-2 rounded-lg text-[13px] transition-colors text-left"
                      style={{
                        background: isSelected ? "var(--primary-subtle)" : "transparent",
                        color: isSelected ? "var(--primary)" : "var(--text-secondary)",
                      }}
                      onClick={onClose}
                      onMouseEnter={() => setSelectedIndex(i)}
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span className="flex-1 min-w-0 truncate">{cmd.label}</span>
                      {cmd.shortcut && (
                        <kbd
                          className="text-[10px] font-mono px-1.5 py-0.5 rounded shrink-0"
                          style={{
                            background: isSelected ? "var(--primary-glow)" : "var(--bg-inset)",
                            color: isSelected ? "var(--primary)" : "var(--text-dim)",
                          }}
                        >
                          {cmd.shortcut}
                        </kbd>
                      )}
                      <ArrowRight className="w-3 h-3 shrink-0 opacity-0 group-hover:opacity-100" />
                    </Link>
                  );
                })
              )}
            </div>

            {/* Footer hint */}
            <div
              className="flex items-center gap-4 px-4 py-2.5 text-[11px]"
              style={{ borderTop: "1px solid var(--border)", color: "var(--text-dim)" }}
            >
              <span className="flex items-center gap-1">
                <kbd className="font-mono px-1 py-0.5 rounded" style={{ background: "var(--bg-inset)" }}>↑↓</kbd>
                navigate
              </span>
              <span className="flex items-center gap-1">
                <kbd className="font-mono px-1 py-0.5 rounded" style={{ background: "var(--bg-inset)" }}>↵</kbd>
                select
              </span>
              <span className="flex items-center gap-1">
                <kbd className="font-mono px-1 py-0.5 rounded" style={{ background: "var(--bg-inset)" }}>esc</kbd>
                close
              </span>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
