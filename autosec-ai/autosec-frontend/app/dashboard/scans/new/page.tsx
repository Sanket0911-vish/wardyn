"use client";

import { useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { useRouter } from "next/navigation";
import Link from "next/link";
import type { LucideIcon } from "lucide-react";
import {
  AlertTriangle,
  ArrowLeft,
  Brain,
  CheckCircle,
  ChevronDown,
  ChevronUp,
  Globe,
  Layers,
  Loader2,
  Rocket,
  ScanSearch,
  Settings2,
  Shield,
  ShieldCheck,
  Terminal,
  Zap,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import { apiRequest } from "@/lib/vapt-data";

type ScanPolicy = "quick" | "standard" | "deep";
type ScanMode = "safe" | "moderate" | "attack";

const SCAN_POLICIES: {
  id: ScanPolicy;
  icon: LucideIcon;
  name: string;
  desc: string;
  maxCrawlDepth: number;
  maxPages: number;
}[] = [
  {
    id: "quick",
    icon: Zap,
    name: "Quick",
    desc: "Lower crawl depth and page limit for a fast check.",
    maxCrawlDepth: 1,
    maxPages: 10,
  },
  {
    id: "standard",
    icon: Shield,
    name: "Standard",
    desc: "Balanced crawl depth and page limit for routine assessments.",
    maxCrawlDepth: 3,
    maxPages: 50,
  },
  {
    id: "deep",
    icon: Brain,
    name: "Deep",
    desc: "Higher crawl depth and page limit within your plan's limits.",
    maxCrawlDepth: 5,
    maxPages: 200,
  },
];

const SCAN_MODES: { id: ScanMode; label: string; desc: string }[] = [
  { id: "safe", label: "Safe", desc: "Passive checks only" },
  { id: "moderate", label: "Moderate", desc: "Standard verification" },
  { id: "attack", label: "Attack", desc: "Explicit authorization required" },
];

const AI_PROVIDERS = [
  { value: "auto", label: "Automatic" },
  { value: "opencode", label: "Opencode" },
  { value: "anthropic", label: "Anthropic" },
];

const fadeUp = { initial: { opacity: 0, y: 8 }, animate: { opacity: 1, y: 0 } };

function normalizeTargetUrl(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed.startsWith("http") ? trimmed : `https://${trimmed}`);
    if (!["http:", "https:"].includes(parsed.protocol)) return null;
    return parsed.href;
  } catch {
    return null;
  }
}

function parseHeaders(input: string): Record<string, string> | null {
  const headers: Record<string, string> = {};
  for (const line of input.split(/\r?\n/)) {
    const entry = line.trim();
    if (!entry) continue;
    const separator = entry.indexOf(":");
    if (separator < 1) return null;
    const key = entry.slice(0, separator).trim();
    const value = entry.slice(separator + 1).trim();
    if (!key || !value) return null;
    headers[key] = value;
  }
  return headers;
}

function parseExclusions(input: string): string[] {
  return input
    .split(/[\n,]/)
    .map((path) => path.trim())
    .filter(Boolean);
}

export default function NewScanPage() {
  const { user } = useAuth();
  const router = useRouter();

  const [url, setUrl] = useState("");
  const [selectedPolicy, setSelectedPolicy] = useState<ScanPolicy>("standard");
  const [scanMode, setScanMode] = useState<ScanMode>("moderate");
  const [attackAuthorized, setAttackAuthorized] = useState(false);
  const [aiProvider, setAiProvider] = useState("auto");
  const [aiActiveTesting, setAiActiveTesting] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [advanced, setAdvanced] = useState({
    verifySsl: false,
    followRedirects: true,
    maxCrawlDepth: 3,
    maxPages: 50,
    crawlTimeout: 10,
    scanTimeout: 15,
    excludePaths: "",
    customHeaders: "",
  });
  const [launching, setLaunching] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const targetUrl = useMemo(() => normalizeTargetUrl(url), [url]);
  const headers = useMemo(() => parseHeaders(advanced.customHeaders), [advanced.customHeaders]);
  const invalidHeaders = headers === null;
  const canStart =
    Boolean(targetUrl) &&
    !invalidHeaders &&
    !launching &&
    Boolean(user) &&
    (scanMode !== "attack" || attackAuthorized);

  const setAdvancedField = <K extends keyof typeof advanced>(
    key: K,
    value: (typeof advanced)[K],
  ) => {
    setAdvanced((current) => ({ ...current, [key]: value }));
  };

  const selectPolicy = (policy: (typeof SCAN_POLICIES)[number]) => {
    setSelectedPolicy(policy.id);
    setAdvanced((current) => ({
      ...current,
      maxCrawlDepth: policy.maxCrawlDepth,
      maxPages: policy.maxPages,
    }));
  };

  const handleLaunch = async () => {
    if (!canStart || !user || !targetUrl || !headers) return;
    setError(null);
    setLaunching(true);
    try {
      const data = await apiRequest<{ scan_id?: string; id?: string }>(user, "/scan", {
        method: "POST",
        body: JSON.stringify({
          target_url: targetUrl,
          scan_policy: selectedPolicy,
          scan_mode: scanMode,
          max_crawl_depth: advanced.maxCrawlDepth,
          max_pages: advanced.maxPages,
          crawl_timeout: advanced.crawlTimeout,
          scan_timeout: advanced.scanTimeout,
          verify_ssl: advanced.verifySsl,
          follow_redirects: advanced.followRedirects,
          exclude_paths: parseExclusions(advanced.excludePaths),
          custom_headers: headers,
          ai_enabled: true,
          ai_active_testing: aiActiveTesting,
          ai_provider: aiProvider,
          authorization_confirmed: true,
          attack_mode_authorized: scanMode === "attack" && attackAuthorized,
        }),
      });
      const scanId = data.scan_id ?? data.id;
      router.push(scanId ? `/dashboard/scans/${scanId}` : "/dashboard/scans");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to start the scan");
      setLaunching(false);
    }
  };

  return (
    <div className="mx-auto" style={{ maxWidth: 1400 }}>
      <AnimatePresence>
        {launching && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[200] flex items-center justify-center"
            style={{ background: "var(--bg-overlay)", backdropFilter: "blur(8px)" }}
          >
            <motion.div
              initial={{ scale: 0.9, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              className="card p-8 text-center max-w-sm w-full"
            >
              <Loader2
                className="mx-auto mb-4 h-8 w-8 animate-spin"
                style={{ color: "var(--primary)" }}
              />
              <p className="text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
                Submitting scan
              </p>
              <p className="mt-1 text-[12px]" style={{ color: "var(--text-muted)" }}>
                Waiting for the scan service to accept the request.
              </p>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      <motion.div
        {...fadeUp}
        className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between"
      >
        <div className="flex min-w-0 items-center gap-3">
          <Link href="/dashboard/scans" className="btn btn-sm btn-ghost shrink-0">
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div className="min-w-0">
            <h1 className="text-[20px] font-bold" style={{ color: "var(--text-primary)" }}>
              New Security Scan
            </h1>
            <p className="text-[13px] mt-0.5" style={{ color: "var(--text-muted)" }}>
              Configure an authorized scan and queue it with the backend scanner.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 sm:justify-end">
          <Link href="/dashboard/scans" className="btn btn-sm btn-secondary">
            Cancel
          </Link>
          <button
            onClick={() => void handleLaunch()}
            disabled={!canStart}
            className="btn btn-sm btn-primary"
          >
            <Rocket className="w-3.5 h-3.5" /> Start Scan
          </button>
        </div>
      </motion.div>

      <div className="grid grid-cols-1 lg:grid-cols-[1fr_320px] gap-6 items-start">
        <div className="space-y-5">
          <motion.div {...fadeUp} transition={{ delay: 0.03 }}>
            <SectionHead icon={Globe} title="Target" />
            <div className="card p-5">
              <div className="flex items-center gap-3">
                <div className="relative flex-1">
                  <Globe
                    className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4"
                    style={{ color: "var(--text-dim)" }}
                  />
                  <input
                    type="url"
                    value={url}
                    onChange={(event) => setUrl(event.target.value)}
                    placeholder="https://example.com"
                    className="input text-base"
                    style={{ paddingLeft: 40, height: 48 }}
                  />
                </div>
                {targetUrl && (
                  <CheckCircle className="w-5 h-5" style={{ color: "var(--success)" }} />
                )}
                {!targetUrl && url.trim() && (
                  <AlertTriangle className="w-5 h-5" style={{ color: "var(--danger)" }} />
                )}
              </div>
              <p className="mt-2 text-xs" style={{ color: "var(--text-dim)" }}>
                A scheme is optional; the scan request uses the normalized URL shown in the summary.
              </p>
            </div>
          </motion.div>

          <motion.div {...fadeUp} transition={{ delay: 0.06 }}>
            <SectionHead icon={Layers} title="Scan policy" />
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              {SCAN_POLICIES.map((policy) => {
                const Icon = policy.icon;
                const active = selectedPolicy === policy.id;
                return (
                  <button
                    key={policy.id}
                    onClick={() => selectPolicy(policy)}
                    className="text-left p-4 rounded-xl transition-all"
                    style={{
                      background: active ? "var(--primary-subtle)" : "var(--bg-card)",
                      border: `2px solid ${active ? "var(--primary)" : "var(--border)"}`,
                    }}
                  >
                    <Icon
                      className="mb-3 w-4 h-4"
                      style={{ color: active ? "var(--primary)" : "var(--text-dim)" }}
                    />
                    <p
                      className="text-[13px] font-semibold"
                      style={{ color: "var(--text-primary)" }}
                    >
                      {policy.name}
                    </p>
                    <p className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
                      {policy.desc}
                    </p>
                    <p className="mt-2 text-xs" style={{ color: "var(--text-dim)" }}>
                      Default depth {policy.maxCrawlDepth} · {policy.maxPages} pages
                    </p>
                  </button>
                );
              })}
            </div>
          </motion.div>

          <motion.div {...fadeUp} transition={{ delay: 0.09 }}>
            <SectionHead icon={ScanSearch} title="Scan behavior" />
            <div className="card p-5 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                {SCAN_MODES.map((mode) => {
                  const active = scanMode === mode.id;
                  return (
                    <button
                      key={mode.id}
                      onClick={() => {
                        setScanMode(mode.id);
                        if (mode.id !== "attack") setAttackAuthorized(false);
                      }}
                      className="rounded-xl p-3 text-left"
                      style={{
                        background: active ? "var(--primary-subtle)" : "var(--bg-inset)",
                        border: `1px solid ${active ? "var(--primary)" : "var(--border)"}`,
                      }}
                    >
                      <p
                        className="text-[12px] font-semibold"
                        style={{ color: active ? "var(--primary)" : "var(--text-primary)" }}
                      >
                        {mode.label}
                      </p>
                      <p className="mt-0.5 text-xs" style={{ color: "var(--text-dim)" }}>
                        {mode.desc}
                      </p>
                    </button>
                  );
                })}
              </div>
              {scanMode === "attack" && (
                <div
                  className="space-y-3 rounded-xl px-4 py-3"
                  style={{
                    background: "var(--danger-subtle)",
                    border: "1px solid var(--danger-strong)",
                    color: "var(--danger)",
                  }}
                >
                  <p className="text-xs">
                    Attack mode requires explicit authorization for the target.
                  </p>
                  <Toggle
                    label="I am authorized to attack this target"
                    checked={attackAuthorized}
                    onChange={setAttackAuthorized}
                  />
                </div>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <label className="block">
                  <span
                    className="mb-1.5 block text-xs font-semibold"
                    style={{ color: "var(--text-dim)" }}
                  >
                    AI provider
                  </span>
                  <select
                    value={aiProvider}
                    onChange={(event) => setAiProvider(event.target.value)}
                    className="input text-base"
                  >
                    {AI_PROVIDERS.map((provider) => (
                      <option key={provider.value} value={provider.value}>
                        {provider.label}
                      </option>
                    ))}
                  </select>
                </label>
                <div className="flex items-end pb-2">
                  <Toggle
                    label="AI active testing"
                    checked={aiActiveTesting}
                    onChange={setAiActiveTesting}
                  />
                </div>
              </div>
            </div>
          </motion.div>

          <motion.div {...fadeUp} transition={{ delay: 0.12 }}>
            <button
              onClick={() => setShowAdvanced((visible) => !visible)}
              className="flex items-center gap-2 mb-3"
            >
              <Settings2 className="w-4 h-4" style={{ color: "var(--text-dim)" }} />
              <span className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>
                Advanced Options
              </span>
              {showAdvanced ? (
                <ChevronUp className="w-4 h-4" style={{ color: "var(--text-dim)" }} />
              ) : (
                <ChevronDown className="w-4 h-4" style={{ color: "var(--text-dim)" }} />
              )}
            </button>
            <AnimatePresence>
              {showAdvanced && (
                <motion.div
                  initial={{ height: 0, opacity: 0 }}
                  animate={{ height: "auto", opacity: 1 }}
                  exit={{ height: 0, opacity: 0 }}
                  className="overflow-hidden"
                >
                  <div className="card p-5 space-y-4">
                    <div className="grid sm:grid-cols-2 lg:grid-cols-2 gap-4">
                      <AdvField
                        label="Crawl depth"
                        value={advanced.maxCrawlDepth}
                        onChange={(value) => setAdvancedField("maxCrawlDepth", value)}
                        min={1}
                        max={10}
                        unit="levels"
                      />
                      <AdvField
                        label="Max pages"
                        value={advanced.maxPages}
                        onChange={(value) => setAdvancedField("maxPages", value)}
                        min={1}
                        max={500}
                        unit="pages"
                      />
                      <AdvField
                        label="Crawl timeout"
                        value={advanced.crawlTimeout}
                        onChange={(value) => setAdvancedField("crawlTimeout", value)}
                        min={1}
                        max={60}
                        unit="sec"
                      />
                      <AdvField
                        label="Scan timeout"
                        value={advanced.scanTimeout}
                        onChange={(value) => setAdvancedField("scanTimeout", value)}
                        min={1}
                        max={120}
                        unit="sec"
                      />
                    </div>
                    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                      <label className="block">
                        <span
                          className="mb-1.5 block text-xs font-semibold"
                          style={{ color: "var(--text-dim)" }}
                        >
                          Excluded paths
                        </span>
                        <textarea
                          value={advanced.excludePaths}
                          onChange={(event) => setAdvancedField("excludePaths", event.target.value)}
                          placeholder={"/logout\n/admin"}
                          className="input text-base"
                          rows={4}
                        />
                      </label>
                      <label className="block">
                        <span
                          className="mb-1.5 block text-xs font-semibold"
                          style={{ color: "var(--text-dim)" }}
                        >
                          Custom headers
                        </span>
                        <textarea
                          value={advanced.customHeaders}
                          onChange={(event) =>
                            setAdvancedField("customHeaders", event.target.value)
                          }
                          placeholder={"X-Custom: value\nAccept-Language: en-US"}
                          className="input text-base"
                          rows={4}
                        />
                        {invalidHeaders && (
                          <span className="mt-1 block text-xs" style={{ color: "var(--danger)" }}>
                            Use one header per line as Name: value.
                          </span>
                        )}
                      </label>
                    </div>
                    <div
                      className="flex flex-wrap gap-6 border-t pt-4"
                      style={{ borderColor: "var(--border-subtle)" }}
                    >
                      <Toggle
                        label="Verify TLS certificates"
                        checked={advanced.verifySsl}
                        onChange={(value) => setAdvancedField("verifySsl", value)}
                      />
                      <Toggle
                        label="Follow redirects"
                        checked={advanced.followRedirects}
                        onChange={(value) => setAdvancedField("followRedirects", value)}
                      />
                    </div>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </motion.div>
        </div>

        <div className="lg:sticky lg:top-6 space-y-4">
          <motion.div {...fadeUp} transition={{ delay: 0.06 }}>
            <div className="card p-5">
              <h3
                className="text-[13px] font-semibold mb-4"
                style={{ color: "var(--text-primary)" }}
              >
                Scan Summary
              </h3>
              <div
                className="space-y-2 pb-4 mb-4"
                style={{ borderBottom: "1px solid var(--border-subtle)" }}
              >
                <SummaryRow label="Target" value={targetUrl ?? "Enter a URL"} />
                <SummaryRow label="Policy" value={selectedPolicy} />
                <SummaryRow label="Mode" value={scanMode} />
                <SummaryRow label="Crawl depth" value={String(advanced.maxCrawlDepth)} />
                <SummaryRow label="Max pages" value={String(advanced.maxPages)} />
                <SummaryRow
                  label="TLS verify"
                  value={advanced.verifySsl ? "Enabled" : "Disabled"}
                />
                <SummaryRow
                  label="Redirects"
                  value={advanced.followRedirects ? "Followed" : "Ignored"}
                />
                <SummaryRow label="AI provider" value={aiProvider} />
                <SummaryRow label="AI active" value={aiActiveTesting ? "Enabled" : "Disabled"} />
                <SummaryRow
                  label="Exclusions"
                  value={String(parseExclusions(advanced.excludePaths).length)}
                />
                <SummaryRow
                  label="Headers"
                  value={String(headers ? Object.keys(headers).length : 0)}
                />
              </div>
              {error && (
                <div
                  className="mb-3 px-3 py-2.5 rounded-lg text-[12px] font-medium"
                  style={{
                    background: "var(--danger-subtle)",
                    border: "1px solid var(--danger-strong)",
                    color: "var(--danger)",
                  }}
                >
                  {error}
                </div>
              )}
              <button
                onClick={() => void handleLaunch()}
                disabled={!canStart}
                className="btn btn-primary w-full"
                style={{ height: 44 }}
              >
                <Rocket className="w-4 h-4" /> Launch Scan
              </button>
            </div>
          </motion.div>

          <motion.div {...fadeUp} transition={{ delay: 0.1 }}>
            <div className="card p-4">
              <div className="flex items-center gap-2 mb-3">
                <Terminal className="w-4 h-4" style={{ color: "var(--primary)" }} />
                <span
                  className="text-[12px] font-semibold"
                  style={{ color: "var(--text-primary)" }}
                >
                  Scan setup notes
                </span>
              </div>
              <ul className="space-y-2">
                {[
                  "Plan limits are enforced by the backend for crawl depth and page count.",
                  "TLS verification is off by default and applies only to this scan.",
                  "Attack mode needs explicit authorization before the scan can start.",
                ].map((tip) => (
                  <li
                    key={tip}
                    className="flex items-start gap-2 text-xs"
                    style={{ color: "var(--text-muted)" }}
                  >
                    <ShieldCheck
                      className="w-3 h-3 shrink-0 mt-0.5"
                      style={{ color: "var(--primary)" }}
                    />
                    {tip}
                  </li>
                ))}
              </ul>
            </div>
          </motion.div>
        </div>
      </div>
    </div>
  );
}

function SectionHead({ icon: Icon, title }: { icon: LucideIcon; title: string }) {
  return (
    <div className="flex items-center gap-2 mb-3">
      <Icon className="w-4 h-4" style={{ color: "var(--primary)" }} />
      <h2 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>
        {title}
      </h2>
    </div>
  );
}

function SummaryRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <span className="text-xs" style={{ color: "var(--text-dim)" }}>
        {label}
      </span>
      <span className="text-xs font-medium truncate" style={{ color: "var(--text-secondary)" }}>
        {value}
      </span>
    </div>
  );
}

function AdvField({
  label,
  value,
  onChange,
  min,
  max,
  unit,
}: {
  label: string;
  value: number;
  onChange: (value: number) => void;
  min: number;
  max: number;
  unit: string;
}) {
  return (
    <div>
      <label className="text-xs font-semibold mb-1.5 block" style={{ color: "var(--text-dim)" }}>
        {label}
      </label>
      <div className="flex items-center gap-2">
        <input
          type="range"
          min={min}
          max={max}
          value={value}
          onChange={(event) => onChange(Number(event.target.value))}
          className="flex-1 h-1 rounded-full appearance-none cursor-pointer"
          style={{ background: "var(--border)" }}
        />
        <span
          className="text-xs font-mono w-12 text-right"
          style={{ color: "var(--text-secondary)" }}
        >
          {value}
          {unit === "sec" ? "s" : ` ${unit}`}
        </span>
      </div>
    </div>
  );
}

function Toggle({
  label,
  checked,
  onChange,
}: {
  label: string;
  checked: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <label className="flex items-center gap-2 cursor-pointer">
      <button
        type="button"
        onClick={() => onChange(!checked)}
        className="relative w-8 h-[18px] rounded-full transition-colors shrink-0"
        style={{ background: checked ? "var(--primary)" : "var(--border-medium)" }}
      >
        <span
          className="absolute top-[2px] left-[2px] w-[14px] h-[14px] rounded-full bg-white transition-transform"
          style={{ transform: checked ? "translateX(14px)" : "translateX(0)" }}
        />
      </button>
      <span className="text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
        {label}
      </span>
    </label>
  );
}
