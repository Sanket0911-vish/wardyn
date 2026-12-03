"use client";

import { type LucideIcon } from "lucide-react";

interface SectionItem {
  key: string;
  label: string;
  icon: LucideIcon;
}

interface SectionGroup {
  category: string;
  items: SectionItem[];
}

interface SettingsSidebarProps {
  sections: SectionGroup[];
  activeSection: string;
  onSectionChange: (key: string) => void;
}

export function SettingsSidebar({
  sections,
  activeSection,
  onSectionChange,
}: SettingsSidebarProps) {
  return (
    <nav className="w-full space-y-6">
      {sections.map((group) => (
        <div key={group.category}>
          <p
            className="text-[10px] font-bold uppercase tracking-[0.12em] mb-2 px-3"
            style={{ color: "var(--text-dim)" }}
          >
            {group.category}
          </p>
          <div className="space-y-0.5">
            {group.items.map((item) => {
              const isActive = activeSection === item.key;
              return (
                <button
                  key={item.key}
                  onClick={() => onSectionChange(item.key)}
                  className="w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-[12px] font-medium transition-all duration-200 text-left"
                  style={{
                    background: isActive ? "var(--primary-subtle)" : "transparent",
                    color: isActive ? "var(--primary)" : "var(--text-secondary)",
                  }}
                  onMouseEnter={(e) => {
                    if (!isActive) {
                      e.currentTarget.style.background = "var(--bg-card-hover)";
                      e.currentTarget.style.color = "var(--text-primary)";
                    }
                  }}
                  onMouseLeave={(e) => {
                    if (!isActive) {
                      e.currentTarget.style.background = "transparent";
                      e.currentTarget.style.color = "var(--text-secondary)";
                    }
                  }}
                >
                  <item.icon className="w-3.5 h-3.5 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>
        </div>
      ))}
    </nav>
  );
}
