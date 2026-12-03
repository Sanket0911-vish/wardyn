"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { useRouter } from "next/navigation";
import {
  Activity,
  ArrowRight,
  BarChart3,
  Bell,
  Command,
  CreditCard,
  FileText,
  FolderGit2,
  Layers3,
  Plus,
  Radar,
  ScanSearch,
  Search,
  Settings2,
  ShieldCheck,
  Sparkles,
  Target,
  UserRound,
  Wrench,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import { fetchScans, hostOf, statusMeta, type ScanReport } from "@/lib/vapt-data";

type CommandItem = {
  id: string;
  label: string;
  hint: string;
  href: string;
  icon: typeof Activity;
  group: "Go to" | "Action" | "Scans";
};

const COMMANDS: CommandItem[] = [
  {
    id: "overview",
    label: "Overview",
    hint: "Security posture",
    href: "/dashboard",
    icon: Activity,
    group: "Go to",
  },
  {
    id: "scans",
    label: "Scans",
    hint: "Assessment history",
    href: "/dashboard/scans",
    icon: ScanSearch,
    group: "Go to",
  },
  {
    id: "findings",
    label: "Findings",
    hint: "Vulnerability explorer",
    href: "/dashboard/findings",
    icon: ShieldCheck,
    group: "Go to",
  },
  {
    id: "evidence",
    label: "Evidence",
    hint: "Recorded proof and hashes",
    href: "/dashboard/evidence",
    icon: Layers3,
    group: "Go to",
  },
  {
    id: "ai",
    label: "AI Analysis",
    hint: "Grounded security analysis",
    href: "/dashboard/ai",
    icon: Sparkles,
    group: "Go to",
  },
  {
    id: "analytics",
    label: "Analytics",
    hint: "Scan-derived trends",
    href: "/dashboard/analytics",
    icon: BarChart3,
    group: "Go to",
  },
  {
    id: "reports",
    label: "Reports",
    hint: "Generate and download",
    href: "/dashboard/reports",
    icon: FileText,
    group: "Go to",
  },
  {
    id: "remediation",
    label: "Remediation",
    hint: "Tracker from scan data",
    href: "/dashboard/remediation",
    icon: Wrench,
    group: "Go to",
  },
  {
    id: "retests",
    label: "Retests",
    hint: "Recorded retest results",
    href: "/dashboard/retests",
    icon: Target,
    group: "Go to",
  },
  {
    id: "targets",
    label: "Targets",
    hint: "Grouped from scan history",
    href: "/dashboard/targets",
    icon: FolderGit2,
    group: "Go to",
  },
  {
    id: "settings",
    label: "Settings",
    hint: "Workspace preferences",
    href: "/dashboard/settings",
    icon: Settings2,
    group: "Go to",
  },
  {
    id: "profile",
    label: "Profile",
    hint: "Authenticated identity",
    href: "/dashboard/profile",
    icon: UserRound,
    group: "Go to",
  },
  {
    id: "billing",
    label: "Billing",
    hint: "Plan and usage",
    href: "/dashboard/billing",
    icon: CreditCard,
    group: "Go to",
  },
  {
    id: "notifications",
    label: "Notifications",
    hint: "Current notifications",
    href: "/dashboard/notifications",
    icon: Bell,
    group: "Go to",
  },
  {
    id: "new-scan",
    label: "Start new scan",
    hint: "Open scan wizard",
    href: "/dashboard/scans/new",
    icon: Plus,
    group: "Action",
  },
];

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { user } = useAuth();
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [scans, setScans] = useState<ScanReport[]>([]);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    let active = true;
    setQuery("");
    setSelectedIndex(0);
    setTimeout(() => inputRef.current?.focus(), 30);
    if (user) {
      fetchScans(user)
        .then((data) => {
          if (active) setScans(data.slice(0, 8));
        })
        .catch(() => {
          if (active) setScans([]);
        });
    }
    return () => {
      active = false;
    };
  }, [open, user]);

  const items = useMemo<CommandItem[]>(() => {
    const scanItems: CommandItem[] = scans.map((scan) => ({
      id: `scan-${scan.scan_id}`,
      label: hostOf(scan.target_url),
      hint: `${statusMeta(scan.status).label} · ${scan.scan_id.slice(0, 8)}`,
      href: `/dashboard/scans/${scan.scan_id}`,
      icon: Radar,
      group: "Scans",
    }));
    return [...COMMANDS, ...scanItems];
  }, [scans]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return items;
    return items.filter((item) => `${item.label} ${item.hint}`.toLowerCase().includes(needle));
  }, [items, query]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query]);

  function select(item: CommandItem) {
    onClose();
    router.push(item.href);
  }

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (!open) return;
      if (event.key === "ArrowDown") {
        event.preventDefault();
        setSelectedIndex((index) => Math.min(index + 1, filtered.length - 1));
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        setSelectedIndex((index) => Math.max(index - 1, 0));
      } else if (event.key === "Enter" && filtered[selectedIndex]) {
        event.preventDefault();
        select(filtered[selectedIndex]);
      } else if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    }
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [open, filtered, selectedIndex, onClose]);

  const groups = ["Go to", "Action", "Scans"] as const;
  let flatIndex = -1;

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.12 }}
          className="fixed inset-0 z-[90] flex items-start justify-center px-4 pt-[12vh]"
          style={{ background: "var(--bg-overlay)", backdropFilter: "blur(3px)" }}
          onClick={onClose}
        >
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-label="Command palette"
            initial={{ opacity: 0, y: -8, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -8, scale: 0.98 }}
            transition={{ duration: 0.14 }}
            className="w-full max-w-xl overflow-hidden rounded-2xl"
            style={{
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-medium)",
              boxShadow: "var(--shadow-xl)",
            }}
            onClick={(event) => event.stopPropagation()}
          >
            <div
              className="flex items-center gap-3 px-4"
              style={{ borderBottom: "1px solid var(--border)" }}
            >
              <Command className="w-4 h-4 shrink-0" style={{ color: "var(--primary)" }} />
              <input
                ref={inputRef}
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search commands or recent scans…"
                className="flex-1 bg-transparent py-3.5 text-base outline-none"
                style={{ color: "var(--text-primary)" }}
                aria-label="Search commands"
              />
              <kbd
                className="rounded px-1.5 py-0.5 font-mono text-[10px]"
                style={{ background: "var(--bg-inset)", color: "var(--text-dim)" }}
              >
                ESC
              </kbd>
            </div>

            <div className="app-scroll max-h-[55vh] overflow-y-auto p-2">
              {filtered.length === 0 ? (
                <div className="px-4 py-10 text-center">
                  <Search className="mx-auto mb-3 w-6 h-6" style={{ color: "var(--text-dim)" }} />
                  <p className="text-[12px]" style={{ color: "var(--text-muted)" }}>
                    No commands match “{query}”
                  </p>
                </div>
              ) : (
                groups.map((group) => {
                  const groupItems = filtered.filter((item) => item.group === group);
                  if (!groupItems.length) return null;
                  return (
                    <div key={group} className="mb-2">
                      <p className="app-kicker px-3 py-1.5">{group}</p>
                      {groupItems.map((item) => {
                        flatIndex += 1;
                        const index = flatIndex;
                        const Icon = item.icon;
                        const selected = index === selectedIndex;
                        return (
                          <button
                            key={item.id}
                            type="button"
                            onClick={() => select(item)}
                            onMouseEnter={() => setSelectedIndex(index)}
                            className="flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left transition-colors"
                            style={{
                              background: selected ? "var(--primary-subtle)" : "transparent",
                              color: selected ? "var(--primary)" : "var(--text-secondary)",
                            }}
                          >
                            <Icon className="w-4 h-4 shrink-0" />
                            <span className="min-w-0 flex-1">
                              <span className="block truncate text-[12px] font-medium">
                                {item.label}
                              </span>
                              <span
                                className="block truncate text-[10px]"
                                style={{ color: "var(--text-dim)" }}
                              >
                                {item.hint}
                              </span>
                            </span>
                            <ArrowRight
                              className="w-3.5 h-3.5 shrink-0 opacity-0"
                              style={{ opacity: selected ? 1 : 0 }}
                            />
                          </button>
                        );
                      })}
                    </div>
                  );
                })
              )}
            </div>

            <div
              className="flex items-center gap-4 px-4 py-2.5 text-[10px]"
              style={{ borderTop: "1px solid var(--border)", color: "var(--text-dim)" }}
            >
              <span>↑↓ navigate</span>
              <span>↵ open</span>
              <span>esc close</span>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
