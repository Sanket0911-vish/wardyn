"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import Link from "next/link";
import { ExternalLink, Fingerprint, Layers3, Search, ShieldCheck, X } from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import {
  EmptyPanel,
  ErrorState,
  InlineNotice,
  LoadingState,
  PageHeader,
  SectionCard,
  SeverityPill,
} from "@/app/components/dashboard/ui";
import {
  fetchScan,
  fetchScans,
  flattenFindings,
  formatDateTime,
  hostOf,
  shortId,
  titleCase,
  type FlatFinding,
  type ScanReport,
} from "@/lib/vapt-data";

export default function EvidencePage() {
  const { user } = useAuth();
  const [details, setDetails] = useState<ScanReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<FlatFinding | null>(null);

  const load = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError("");
    try {
      const scans = await fetchScans(user);
      const completed = scans.filter((scan) => scan.status === "completed").slice(0, 50);
      setDetails(
        await Promise.all(completed.map((scan) => fetchScan(user, scan.scan_id).catch(() => scan))),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load evidence");
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void load();
  }, [load]);

  const findings = useMemo(
    () =>
      flattenFindings(details).filter(
        (finding) =>
          finding.evidence ||
          finding.raw_response_snippet ||
          finding.evidence_refs?.length ||
          finding.evidence_hashes?.length,
      ),
    [details],
  );

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return findings;
    return findings.filter((finding) =>
      [
        finding.name,
        finding.url,
        finding.target_url,
        finding.evidence,
        finding.raw_response_snippet,
        finding.evidence_refs?.join(" "),
        finding.evidence_hashes?.join(" "),
      ].some((value) =>
        String(value ?? "")
          .toLowerCase()
          .includes(needle),
      ),
    );
  }, [findings, query]);

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Proof chain"
        title="Evidence"
        description="Recorded proof, references, and hashes attached to findings by the scanners."
        actions={
          <Link href="/dashboard/findings" className="btn btn-secondary btn-sm">
            All findings
          </Link>
        }
      />
      <InlineNotice tone="info" title="Read-only evidence index">
        Wardyn does not create or upload evidence here. This view only displays values present in
        completed scan records.
      </InlineNotice>

      {loading ? (
        <div className="app-panel">
          <LoadingState label="Loading evidence index" />
        </div>
      ) : error ? (
        <div className="app-panel">
          <ErrorState message={error} onRetry={() => void load()} />
        </div>
      ) : findings.length === 0 ? (
        <div className="app-panel">
          <EmptyPanel
            icon={ShieldCheck}
            title="No recorded evidence"
            description="Completed findings with evidence, request snippets, references, or hashes will appear here."
            actionLabel="View scans"
            actionHref="/dashboard/scans"
          />
        </div>
      ) : (
        <>
          <SectionCard
            title="Evidence index"
            subtitle={`${filtered.length} evidence-bearing findings`}
            bodyClassName="p-4"
          >
            <label className="relative block max-w-md">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 w-3.5 h-3.5 -translate-y-1/2"
                style={{ color: "var(--text-dim)" }}
              />
              <input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search evidence, hashes, references…"
                className="input py-1.5 pl-9 text-base"
                style={{ background: "var(--bg-inset)" }}
              />
            </label>
          </SectionCard>

          <div className="grid gap-3 lg:grid-cols-2">
            {filtered.map((finding, index) => (
              <button
                key={`${finding.scan_id}-${finding.vuln_id}-${index}`}
                onClick={() => setSelected(finding)}
                className="app-panel app-focus p-4 text-left"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="mb-2 flex items-center gap-2">
                      <SeverityPill severity={finding.severity} />
                      <span className="text-[10px]" style={{ color: "var(--text-dim)" }}>
                        {shortId(finding.scan_id)}
                      </span>
                    </div>
                    <p
                      className="truncate text-[12px] font-medium"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {finding.name}
                    </p>
                    <p className="mt-1 truncate text-[10px]" style={{ color: "var(--text-muted)" }}>
                      {hostOf(finding.url || finding.target_url)}
                    </p>
                  </div>
                  <Fingerprint className="w-4 h-4 shrink-0" style={{ color: "var(--primary)" }} />
                </div>
                <div className="mt-3 flex flex-wrap gap-2">
                  <span
                    className="chip"
                    style={{ background: "var(--bg-inset)", color: "var(--text-dim)" }}
                  >
                    {finding.evidence_refs?.length ?? 0} refs
                  </span>
                  <span
                    className="chip"
                    style={{ background: "var(--bg-inset)", color: "var(--text-dim)" }}
                  >
                    {finding.evidence_hashes?.length ?? 0} hashes
                  </span>
                  <span
                    className="chip"
                    style={{ background: "var(--bg-inset)", color: "var(--text-dim)" }}
                  >
                    {titleCase(finding.validation_status || "unvalidated")}
                  </span>
                </div>
              </button>
            ))}
          </div>
        </>
      )}

      <AnimatePresence>
        {selected && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[80] grid place-items-center p-4"
            style={{ background: "var(--bg-overlay)" }}
            onClick={() => setSelected(null)}
          >
            <motion.div
              role="dialog"
              aria-modal="true"
              aria-label="Evidence details"
              initial={{ opacity: 0, scale: 0.98 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.98 }}
              className="app-scroll max-h-[85vh] w-full max-w-2xl overflow-y-auto rounded-2xl p-6"
              style={{ background: "var(--bg-elevated)", border: "1px solid var(--border-medium)" }}
              onClick={(event) => event.stopPropagation()}
            >
              <div className="flex items-start justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2">
                    <Layers3 className="w-4 h-4" style={{ color: "var(--primary)" }} />
                    <span className="app-kicker">Evidence record</span>
                  </div>
                  <h2
                    className="mt-2 text-[17px] font-semibold"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {selected.name}
                  </h2>
                  <p className="mt-1 text-[11px]" style={{ color: "var(--text-dim)" }}>
                    {formatDateTime(selected.first_detected || selected.scan_start)} ·{" "}
                    {shortId(selected.scan_id)}
                  </p>
                </div>
                <button
                  onClick={() => setSelected(null)}
                  className="rounded-lg p-1.5"
                  style={{ color: "var(--text-dim)" }}
                  aria-label="Close"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="mt-5 space-y-4">
                {(selected.evidence_refs?.length ?? 0) > 0 && (
                  <div>
                    <p className="app-kicker">References</p>
                    <div className="mt-2 flex flex-wrap gap-2">
                      {selected.evidence_refs.map((ref, index) => (
                        <span
                          key={`${ref}-${index}`}
                          className="app-mono chip"
                          style={{ background: "var(--bg-inset)", color: "var(--text-secondary)" }}
                        >
                          {ref}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                {(selected.evidence_hashes?.length ?? 0) > 0 && (
                  <div>
                    <p className="app-kicker">Integrity hashes</p>
                    <div className="mt-2 space-y-1">
                      {selected.evidence_hashes.map((hash, index) => (
                        <p
                          key={`${hash}-${index}`}
                          className="app-mono break-all rounded-lg p-2 text-[10px]"
                          style={{ background: "var(--bg-inset)", color: "var(--text-muted)" }}
                        >
                          {hash}
                        </p>
                      ))}
                    </div>
                  </div>
                )}
                {selected.evidence && (
                  <div>
                    <p className="app-kicker">Finding evidence</p>
                    <pre
                      className="app-scroll mt-2 overflow-x-auto rounded-lg p-3 text-[10px] leading-relaxed"
                      style={{ background: "var(--bg-inset)", color: "var(--text-secondary)" }}
                    >
                      {selected.evidence}
                    </pre>
                  </div>
                )}
                {selected.raw_response_snippet && (
                  <div>
                    <p className="app-kicker">Raw response snippet</p>
                    <pre
                      className="app-scroll mt-2 overflow-x-auto rounded-lg p-3 text-[10px] leading-relaxed"
                      style={{ background: "var(--bg-inset)", color: "var(--text-secondary)" }}
                    >
                      {selected.raw_response_snippet}
                    </pre>
                  </div>
                )}
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="app-panel p-3">
                    <p className="app-kicker">Affected URL</p>
                    <p className="mt-1 break-all text-[11px]" style={{ color: "var(--primary)" }}>
                      {selected.url}
                    </p>
                  </div>
                  <div className="app-panel p-3">
                    <p className="app-kicker">Parameter</p>
                    <p className="mt-1 text-[11px]" style={{ color: "var(--text-primary)" }}>
                      {selected.parameter || "Not recorded"}
                    </p>
                  </div>
                </div>
                <Link
                  href={`/dashboard/scans/${selected.scan_id}`}
                  className="btn btn-secondary btn-sm"
                >
                  Open assessment <ExternalLink className="w-3 h-3" />
                </Link>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
