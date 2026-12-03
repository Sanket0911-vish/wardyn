"use client";

import Link from "next/link";
import { ChevronRight, Home } from "lucide-react";

export interface BreadcrumbItem {
  label: string;
  href?: string;
}

interface BreadcrumbsProps {
  items: BreadcrumbItem[];
}

export function Breadcrumbs({ items }: BreadcrumbsProps) {
  return (
    <nav className="flex items-center gap-1.5 text-[12px]" aria-label="Breadcrumb">
      <Link
        href="/dashboard"
        className="flex items-center gap-1 transition-colors"
        style={{ color: "var(--text-dim)" }}
        onMouseEnter={(e) => {
          e.currentTarget.style.color = "var(--primary)";
        }}
        onMouseLeave={(e) => {
          e.currentTarget.style.color = "var(--text-dim)";
        }}
      >
        <Home className="w-3.5 h-3.5" />
        <span>Home</span>
      </Link>

      {items.map((item, i) => (
        <span key={i} className="flex items-center gap-1.5">
          <ChevronRight className="w-3 h-3" style={{ color: "var(--text-dim)", opacity: 0.5 }} />
          {item.href ? (
            <Link
              href={item.href}
              className="transition-colors"
              style={{ color: "var(--text-muted)" }}
              onMouseEnter={(e) => {
                e.currentTarget.style.color = "var(--primary)";
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.color = "var(--text-muted)";
              }}
            >
              {item.label}
            </Link>
          ) : (
            <span className="font-medium" style={{ color: "var(--text-primary)" }}>
              {item.label}
            </span>
          )}
        </span>
      ))}
    </nav>
  );
}
