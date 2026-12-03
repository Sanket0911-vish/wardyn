"use client";

import { useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
} from "lucide-react";

export interface Column<T> {
  key: string;
  label: string;
  sortable?: boolean;
  render?: (item: T) => React.ReactNode;
  className?: string;
}

interface DataTableProps<T> {
  columns: Column<T>[];
  data: T[];
  pageSize?: number;
  searchable?: boolean;
  searchPlaceholder?: string;
  searchKey?: string;
  emptyMessage?: string;
  emptyIcon?: React.ReactNode;
  actions?: React.ReactNode;
  bulkActions?: { label: string; onClick: (selected: T[]) => void }[];
}

export function DataTable<T extends Record<string, unknown>>({
  columns,
  data,
  pageSize = 10,
  searchable,
  searchPlaceholder,
  searchKey,
  emptyMessage,
  emptyIcon,
  actions,
  bulkActions,
}: DataTableProps<T>) {
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<string | null>(null);
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");
  const [selected, setSelected] = useState<Set<number>>(new Set());

  const filtered = data.filter((item) => {
    if (!search || !searchKey) return true;
    const val = String(item[searchKey] || "").toLowerCase();
    return val.includes(search.toLowerCase());
  });

  const sorted = [...filtered].sort((a, b) => {
    if (!sortKey) return 0;
    const av = a[sortKey],
      bv = b[sortKey];
    const cmp = String(av).localeCompare(String(bv), undefined, { numeric: true });
    return sortDir === "asc" ? cmp : -cmp;
  });

  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const paged = sorted.slice((page - 1) * pageSize, page * pageSize);

  const toggleSort = (key: string) => {
    if (sortKey === key) setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    else {
      setSortKey(key);
      setSortDir("asc");
    }
  };

  const toggleSelectAll = () => {
    if (selected.size === paged.length) setSelected(new Set());
    else setSelected(new Set(paged.map((_, i) => (page - 1) * pageSize + i)));
  };

  const toggleRow = (idx: number) => {
    const next = new Set(selected);
    next.has(idx) ? next.delete(idx) : next.add(idx);
    setSelected(next);
  };

  return (
    <div className="w-full">
      {(searchable || actions) && (
        <div className="flex items-center gap-3 border-b border-[var(--border)] px-5 py-4 sm:px-6">
          {searchable && (
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder={searchPlaceholder || "Search..."}
              className="input max-w-xs text-base"
              style={{ padding: "8px 12px" }}
            />
          )}
          <div className="flex-1" />
          {actions}
        </div>
      )}

      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr>
              {bulkActions && (
                <th style={{ width: 40 }}>
                  <input
                    type="checkbox"
                    checked={selected.size === paged.length && paged.length > 0}
                    onChange={toggleSelectAll}
                    className="rounded"
                    style={{ accentColor: "var(--primary)" }}
                  />
                </th>
              )}
              {columns.map((col) => (
                <th
                  key={col.key}
                  className={`${col.sortable ? "cursor-pointer select-none" : ""} ${col.className || ""}`}
                  onClick={() => col.sortable && toggleSort(col.key)}
                >
                  <span className="flex items-center gap-1">
                    {col.label}
                    {col.sortable &&
                      sortKey === col.key &&
                      (sortDir === "asc" ? (
                        <ArrowUp className="w-3 h-3" />
                      ) : (
                        <ArrowDown className="w-3 h-3" />
                      ))}
                    {col.sortable && sortKey !== col.key && (
                      <ArrowUpDown className="w-3 h-3 opacity-30" />
                    )}
                  </span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {paged.length === 0 && (
              <tr>
                <td colSpan={columns.length + (bulkActions ? 1 : 0)} className="text-center py-12">
                  {emptyIcon}
                  <p
                    className="text-[13px] font-medium mt-2"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {emptyMessage || "No data"}
                  </p>
                </td>
              </tr>
            )}
            {paged.map((item, i) => {
              const globalIdx = (page - 1) * pageSize + i;
              return (
                <tr
                  key={globalIdx}
                  style={
                    selected.has(globalIdx) ? { background: "var(--primary-subtle)" } : undefined
                  }
                >
                  {bulkActions && (
                    <td>
                      <input
                        type="checkbox"
                        checked={selected.has(globalIdx)}
                        onChange={() => toggleRow(globalIdx)}
                        style={{ accentColor: "var(--primary)" }}
                      />
                    </td>
                  )}
                  {columns.map((col) => (
                    <td key={col.key} className={col.className || ""}>
                      {col.render ? col.render(item) : String(item[col.key] ?? "")}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {sorted.length > pageSize && (
        <div className="flex flex-col gap-2 border-t border-[var(--border)] px-5 py-3 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span className="text-xs" style={{ color: "var(--text-dim)" }}>
            Showing {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, sorted.length)} of{" "}
            {sorted.length}
          </span>
          <div className="flex flex-wrap items-center gap-1">
            <button
              onClick={() => setPage(1)}
              disabled={page === 1}
              className="btn btn-xs btn-ghost"
              style={{ opacity: page === 1 ? 0.3 : 1 }}
            >
              <ChevronsLeft className="w-3.5 h-3.5" />
            </button>
            <button
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page === 1}
              className="btn btn-xs btn-ghost"
              style={{ opacity: page === 1 ? 0.3 : 1 }}
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>
            {Array.from({ length: Math.min(5, totalPages) }, (_, i) => {
              const start = Math.max(1, Math.min(page - 2, totalPages - 4));
              const p = start + i;
              if (p > totalPages) return null;
              return (
                <button
                  key={p}
                  onClick={() => setPage(p)}
                  className="btn btn-xs"
                  style={{
                    background: p === page ? "var(--primary)" : "transparent",
                    color: p === page ? "#fff" : "var(--text-muted)",
                  }}
                >
                  {p}
                </button>
              );
            })}
            <button
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={page === totalPages}
              className="btn btn-xs btn-ghost"
              style={{ opacity: page === totalPages ? 0.3 : 1 }}
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
            <button
              onClick={() => setPage(totalPages)}
              disabled={page === totalPages}
              className="btn btn-xs btn-ghost"
              style={{ opacity: page === totalPages ? 0.3 : 1 }}
            >
              <ChevronsRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
