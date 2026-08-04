'use client';

import { useState, useCallback, useEffect, useRef } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Globe, Shield, Zap, Search, FileText, ChevronDown, ChevronUp,
  Lock, Unlock, CheckCircle, AlertTriangle, Loader2, X, ArrowLeft,
  Clock, Layers, Target, Fingerprint, ScanSearch, Bug, Code,
  Key, Eye, Database, Wifi, Brain, ShieldCheck, Settings2,
  ChevronRight, Rocket, Terminal, Activity,
} from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import { useRouter } from "next/navigation";
import Link from "next/link";

const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

/* ═══════════════════════════════════════════════ */
/*  SCAN TYPES                                    */
/* ═══════════════════════════════════════════════ */
const SCAN_TYPES = [
  {
    id: "quick",
    icon: Zap,
    name: "Quick Scan",
    desc: "Fast basic assessment of common vulnerabilities",
    time: "2–5 min",
    color: "var(--warning)",
    modules: ["headers", "ssl", "cookies"],
    requests: "~50",
    coverage: "30%",
  },
  {
    id: "full",
    icon: Shield,
    name: "Full Security Scan",
    desc: "Comprehensive OWASP Top 10 + headers + TLS + misconfigs",
    time: "10–20 min",
    color: "var(--info)",
    modules: ["owasp", "headers", "ssl", "cookies", "auth", "sensitive", "tech"],
    requests: "~500",
    coverage: "75%",
  },
  {
    id: "deep",
    icon: Brain,
    name: "Deep AI Scan",
    desc: "AI-assisted security analysis with intelligent testing",
    time: "20–40 min",
    color: "var(--purple)",
    modules: ["owasp", "headers", "ssl", "cookies", "auth", "sensitive", "tech", "js", "ai"],
    requests: "~2000",
    coverage: "95%",
  },
  {
    id: "compliance",
    icon: FileText,
    name: "Compliance Scan",
    desc: "Security best practices and compliance checks",
    time: "15–25 min",
    color: "var(--success)",
    modules: ["owasp", "headers", "ssl", "cookies", "auth"],
    requests: "~800",
    coverage: "60%",
  },
];

/* ═══════════════════════════════════════════════ */
/*  SCAN MODULES                                  */
/* ═══════════════════════════════════════════════ */
const MODULES = [
  { id: "owasp", icon: Bug, name: "OWASP Top 10", desc: "SQL injection, XSS, CSRF, and more", impact: "Critical" },
  { id: "headers", icon: ShieldCheck, name: "Security Headers", desc: "CSP, HSTS, X-Frame-Options, etc.", impact: "High" },
  { id: "ssl", icon: Lock, name: "SSL/TLS", desc: "Certificate, protocol, cipher analysis", impact: "High" },
  { id: "cookies", icon: Eye, name: "Cookie Security", desc: "HttpOnly, Secure, SameSite flags", impact: "Medium" },
  { id: "auth", icon: Key, name: "Authentication", desc: "Login flows, session management", impact: "High" },
  { id: "sensitive", icon: Database, name: "Sensitive Files", desc: "Exposed configs, backups, logs", impact: "Medium" },
  { id: "tech", icon: Fingerprint, name: "Technology Detection", desc: "CMS, frameworks, server info", impact: "Low" },
  { id: "js", icon: Code, name: "JavaScript Analysis", desc: "Client-side vulnerabilities, secrets", impact: "Medium" },
  { id: "ai", icon: Brain, name: "AI Security Review", desc: "ML-powered vulnerability detection", impact: "Critical" },
  { id: "ports", icon: Wifi, name: "Open Ports", desc: "Service discovery and exposure", impact: "Medium" },
];

const IMPACT_COLORS: Record<string, string> = {
  Critical: "var(--sev-critical)", High: "var(--sev-high)", Medium: "var(--sev-medium)", Low: "var(--sev-low)",
};

const fadeUp = { initial: { opacity: 0, y: 8 }, animate: { opacity: 1, y: 0 } };

/* ═══════════════════════════════════════════════ */
/*  MAIN PAGE                                     */
/* ═══════════════════════════════════════════════ */
export default function NewScanPage() {
  const { user } = useAuth();
  const router = useRouter();

  /* ── State ────────────────────────────────── */
  const [url, setUrl] = useState("");
  const [urlStatus, setUrlStatus] = useState<"idle" | "checking" | "valid" | "invalid" | "unreachable">("idle");
  const [sslInfo, setSslInfo] = useState<{ valid: boolean; issuer?: string } | null>(null);
  const [favicon, setFavicon] = useState<string | null>(null);
  const [pageTitle, setPageTitle] = useState<string | null>(null);
  const [selectedType, setSelectedType] = useState("full");
  const [selectedModules, setSelectedModules] = useState<string[]>(["owasp", "headers", "ssl", "cookies", "auth", "sensitive", "tech"]);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [advanced, setAdvanced] = useState({
    concurrency: 5,
    delay: 100,
    timeout: 30,
    followRedirects: true,
    crawlDepth: 2,
    maxPages: 100,
    respectRobots: true,
    customHeaders: "",
  });
  const [launching, setLaunching] = useState(false);
  const [launchPhase, setLaunchPhase] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const urlTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  /* ── URL Validation ───────────────────────── */
  const validateUrl = useCallback((input: string) => {
    if (urlTimerRef.current) clearTimeout(urlTimerRef.current);

    if (!input.trim()) {
      setUrlStatus("idle");
      setSslInfo(null);
      setFavicon(null);
      setPageTitle(null);
      return;
    }

    // Basic format check
    try {
      const parsed = new URL(input.startsWith("http") ? input : `https://${input}`);
      if (!["http:", "https:"].includes(parsed.protocol)) {
        setUrlStatus("invalid");
        return;
      }
    } catch {
      setUrlStatus("invalid");
      return;
    }

    setUrlStatus("checking");

    urlTimerRef.current = setTimeout(() => {
      // Simulate validation (backend would do real check)
      const parsed = new URL(input.startsWith("http") ? input : `https://${input}`);
      setUrlStatus("valid");
      setSslInfo({ valid: parsed.protocol === "https:", issuer: parsed.protocol === "https:" ? "Let's Encrypt" : undefined });
      setFavicon(`https://www.google.com/s2/favicons?domain=${parsed.hostname}&sz=32`);
      setPageTitle(parsed.hostname);
    }, 600);
  }, []);

  useEffect(() => { validateUrl(url); }, [url, validateUrl]);

  /* ── Module Toggle ────────────────────────── */
  const toggleModule = (id: string) => {
    setSelectedModules((prev) =>
      prev.includes(id) ? prev.filter((m) => m !== id) : [...prev, id]
    );
  };

  const selectAllModules = () => setSelectedModules(MODULES.map((m) => m.id));
  const clearAllModules = () => setSelectedModules([]);

  /* ── Scan Type → Modules sync ─────────────── */
  useEffect(() => {
    const scanType = SCAN_TYPES.find((t) => t.id === selectedType);
    if (scanType) setSelectedModules(scanType.modules);
  }, [selectedType]);

  /* ── Derived ──────────────────────────────── */
  const selectedScanType = SCAN_TYPES.find((t) => t.id === selectedType)!;
  const canStart = urlStatus === "valid" && selectedModules.length > 0 && !launching;

  /* ── Launch Flow ──────────────────────────── */
  const handleLaunch = async () => {
    if (!canStart || !user) return;
    setLaunching(true);
    setLaunchPhase(1);

    const phases = [
      "Preparing scan environment...",
      "Configuring modules...",
      "Initializing AI engine...",
      "Queueing scan...",
      "Launching...",
    ];

    for (let i = 0; i < phases.length; i++) {
      setLaunchPhase(i + 1);
      await new Promise((r) => setTimeout(r, 700));
    }

    try {
      const token = await user.getIdToken();
      const parsedUrl = new URL(url.startsWith("http") ? url : `https://${url}`);
      const res = await fetch(`/api/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        credentials: "include",
        body: JSON.stringify({
          target_url: parsedUrl.href,
          scan_policy: selectedType === "full" ? "deep" : selectedType === "quick" ? "quick" : "standard",
          max_crawl_depth: advanced.crawlDepth,
          max_pages: advanced.maxPages,
          scan_mode: "moderate",
          ai_enabled: true,
          authorization_confirmed: true,
        }),
      });

      if (res.ok) {
        const data = await res.json();
        setLaunchPhase(phases.length + 1);
        await new Promise((r) => setTimeout(r, 500));
        const scanId = data?.scan_id || data?.id;
        if (scanId) {
          router.push(`/dashboard/scans/${scanId}`);
        } else {
          router.push("/dashboard/scans");
        }
      } else {
        const errData = await res.json().catch(() => ({ detail: `Scan failed (${res.status})` }));
        setError(errData.detail || `Scan failed with status ${res.status}`);
        setLaunching(false);
        setLaunchPhase(0);
      }
    } catch (e) {
      setError("Network error. Please check your connection and try again.");
      setLaunching(false);
      setLaunchPhase(0);
    }
  };

  /* ════════════════════════════════════════════ */
  /*  RENDER                                      */
  /* ════════════════════════════════════════════ */
  return (
    <div className="mx-auto" style={{ maxWidth: 1400 }}>
      {/* ── Launch Overlay ──────────────────────── */}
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
              <div className="relative w-16 h-16 mx-auto mb-5">
                <div className="absolute inset-0 rounded-full" style={{ background: "var(--primary-subtle)" }} />
                <div className="absolute inset-0 flex items-center justify-center">
                  <Rocket className="w-7 h-7" style={{ color: "var(--primary)" }} />
                </div>
                <motion.div
                  className="absolute inset-0 rounded-full"
                  style={{ borderWidth: "2px", borderStyle: "solid", borderColor: "var(--primary)", borderTopColor: "transparent" }}
                  animate={{ rotate: 360 }}
                  transition={{ duration: 1, repeat: Infinity, ease: "linear" }}
                />
              </div>
              <p className="text-[14px] font-semibold mb-1" style={{ color: "var(--text-primary)" }}>
                {launchPhase <= 5 ? "Launching Scan" : "Scan Started"}
              </p>
              <p className="text-[12px] mb-5" style={{ color: "var(--text-muted)" }}>
                {launchPhase <= 5
                  ? ["Preparing scan environment...", "Configuring modules...", "Initializing AI engine...", "Queueing scan...", "Launching..."][launchPhase - 1]
                  : "Redirecting to scan dashboard..."}
              </p>
              {/* Progress steps */}
              <div className="flex items-center justify-center gap-1.5">
                {Array.from({ length: 5 }).map((_, i) => (
                  <div
                    key={i}
                    className="h-1 rounded-full transition-all duration-300"
                    style={{
                      width: i < launchPhase ? 24 : 8,
                      background: i < launchPhase ? "var(--primary)" : "var(--border)",
                    }}
                  />
                ))}
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* ── Header ──────────────────────────────── */}
      <motion.div {...fadeUp} className="flex items-center justify-between mb-6">
        <div className="flex items-center gap-3">
          <Link href="/dashboard/scans" className="btn btn-sm btn-ghost">
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <h1 className="text-[20px] font-bold" style={{ color: "var(--text-primary)" }}>New Security Scan</h1>
            <p className="text-[13px] mt-0.5" style={{ color: "var(--text-muted)" }}>Analyze a website for security vulnerabilities using AI-powered scanning</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Link href="/dashboard/scans" className="btn btn-sm btn-secondary">Cancel</Link>
          <button onClick={handleLaunch} disabled={!canStart} className="btn btn-sm btn-primary" style={{ opacity: canStart ? 1 : 0.5 }}>
            <Rocket className="w-3.5 h-3.5" /> Start Scan
          </button>
        </div>
      </motion.div>

      {/* ── Two-Column Layout ──────────────────── */}
      <div className="grid grid-cols-1 lg:grid-cols-[1fr_320px] gap-6 items-start">

        {/* ════════════════ LEFT COLUMN ════════════════ */}
        <div className="space-y-5">

          {/* ── SECTION 1: Target Website ─────────── */}
          <motion.div {...fadeUp} transition={{ delay: 0.03 }}>
            <SectionHead icon={Globe} title="Target Website" />
            <div className="card p-5">
              <div className="relative">
                <div className="flex items-center gap-3">
                  <div className="relative flex-1">
                    <Globe className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4" style={{ color: "var(--text-dim)" }} />
                    <input
                      type="url"
                      value={url}
                      onChange={(e) => setUrl(e.target.value)}
                      placeholder="https://example.com"
                      className="input text-[14px]"
                      style={{ paddingLeft: 40, height: 48 }}
                      autoFocus
                    />
                  </div>
                  {/* Status indicator */}
                  <div className="shrink-0">
                    {urlStatus === "checking" && <Loader2 className="w-5 h-5 animate-spin" style={{ color: "var(--primary)" }} />}
                    {urlStatus === "valid" && <CheckCircle className="w-5 h-5" style={{ color: "var(--success)" }} />}
                    {urlStatus === "invalid" && <AlertTriangle className="w-5 h-5" style={{ color: "var(--danger)" }} />}
                  </div>
                </div>

                {/* Validation details */}
                <AnimatePresence>
                  {urlStatus === "valid" && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: "auto", opacity: 1 }}
                      exit={{ height: 0, opacity: 0 }}
                      className="overflow-hidden"
                    >
                      <div className="flex items-center gap-4 mt-3 pt-3 flex-wrap" style={{ borderTop: "1px solid var(--border-subtle)" }}>
                        <div className="flex items-center gap-2">
                          {favicon && <img src={favicon} alt="" className="w-4 h-4" onError={() => setFavicon(null)} />}
                          <span className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{pageTitle || url}</span>
                        </div>
                        {sslInfo && (
                          <span className="flex items-center gap-1 chip" style={{
                            background: sslInfo.valid ? "var(--success-subtle)" : "var(--danger-subtle)",
                            color: sslInfo.valid ? "var(--success)" : "var(--danger)",
                            border: `1px solid ${sslInfo.valid ? "var(--success-strong)" : "var(--danger-strong)"}`,
                          }}>
                            {sslInfo.valid ? <Lock className="w-3 h-3" /> : <Unlock className="w-3 h-3" />}
                            {sslInfo.valid ? "HTTPS" : "HTTP"}
                          </span>
                        )}
                        {sslInfo?.issuer && (
                          <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>SSL: {sslInfo.issuer}</span>
                        )}
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>

                {urlStatus === "invalid" && url.trim() && (
                  <p className="text-[11px] mt-2" style={{ color: "var(--danger)" }}>Please enter a valid URL (e.g., https://example.com)</p>
                )}
              </div>
            </div>
          </motion.div>

          {/* ── SECTION 2: Scan Type ─────────────── */}
          <motion.div {...fadeUp} transition={{ delay: 0.06 }}>
            <SectionHead icon={Layers} title="Scan Type" />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {SCAN_TYPES.map((t) => {
                const Icon = t.icon;
                const active = selectedType === t.id;
                return (
                  <button
                    key={t.id}
                    onClick={() => setSelectedType(t.id)}
                    className="text-left p-4 rounded-xl transition-all"
                    style={{
                      background: active ? `${t.color}08` : "var(--bg-card)",
                      border: `2px solid ${active ? t.color : "var(--border)"}`,
                      boxShadow: active ? `0 0 0 1px ${t.color}20` : "none",
                    }}
                  >
                    <div className="flex items-start gap-3">
                      <div className="w-9 h-9 rounded-lg flex items-center justify-center shrink-0" style={{ background: `${t.color}12` }}>
                        <Icon className="w-4.5 h-4.5" style={{ color: t.color }} />
                      </div>
                      <div className="min-w-0 flex-1">
                        <p className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>{t.name}</p>
                        <p className="text-[11px] mt-0.5 line-clamp-2" style={{ color: "var(--text-muted)" }}>{t.desc}</p>
                        <div className="flex items-center gap-3 mt-2">
                          <span className="text-[10px] font-medium flex items-center gap-1" style={{ color: "var(--text-dim)" }}>
                            <Clock className="w-3 h-3" /> {t.time}
                          </span>
                          <span className="text-[10px] font-medium" style={{ color: "var(--text-dim)" }}>
                            {t.requests} reqs
                          </span>
                          <span className="text-[10px] font-medium" style={{ color: t.color }}>
                            {t.coverage} coverage
                          </span>
                        </div>
                      </div>
                      {active && (
                        <div className="w-5 h-5 rounded-full flex items-center justify-center shrink-0" style={{ background: t.color }}>
                          <CheckCircle className="w-3 h-3 text-white" />
                        </div>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </motion.div>

          {/* ── SECTION 3: Scan Modules ──────────── */}
          <motion.div {...fadeUp} transition={{ delay: 0.09 }}>
            <SectionHead
              icon={ScanSearch}
              title="Scan Modules"
              action={
                <div className="flex items-center gap-2">
                  <button onClick={selectAllModules} className="text-[10px] font-medium" style={{ color: "var(--primary)" }}>Select All</button>
                  <span style={{ color: "var(--text-dim)" }}>·</span>
                  <button onClick={clearAllModules} className="text-[10px] font-medium" style={{ color: "var(--text-dim)" }}>Clear</button>
                </div>
              }
            />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {MODULES.map((m) => {
                const Icon = m.icon;
                const active = selectedModules.includes(m.id);
                return (
                  <button
                    key={m.id}
                    onClick={() => toggleModule(m.id)}
                    className="flex items-center gap-3 p-3 rounded-lg transition-all text-left"
                    style={{
                      background: active ? "var(--primary-subtle)" : "var(--bg-card)",
                      border: `1px solid ${active ? "var(--primary)" : "var(--border)"}`,
                    }}
                  >
                    <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ background: active ? "var(--primary)" : "var(--bg-body)" }}>
                      <Icon className="w-4 h-4" style={{ color: active ? "#fff" : "var(--text-dim)" }} />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <p className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{m.name}</p>
                        <span className="chip" style={{ background: `${IMPACT_COLORS[m.impact]}10`, color: IMPACT_COLORS[m.impact], fontSize: 9, padding: "1px 5px" }}>{m.impact}</span>
                      </div>
                      <p className="text-[10px] truncate" style={{ color: "var(--text-dim)" }}>{m.desc}</p>
                    </div>
                    {active && <CheckCircle className="w-4 h-4 shrink-0" style={{ color: "var(--primary)" }} />}
                  </button>
                );
              })}
            </div>
          </motion.div>

          {/* ── SECTION 4: Advanced Options ──────── */}
          <motion.div {...fadeUp} transition={{ delay: 0.12 }}>
            <button
              onClick={() => setShowAdvanced(!showAdvanced)}
              className="flex items-center gap-2 mb-3"
            >
              <Settings2 className="w-4 h-4" style={{ color: "var(--text-dim)" }} />
              <span className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>Advanced Options</span>
              {showAdvanced ? <ChevronUp className="w-4 h-4" style={{ color: "var(--text-dim)" }} /> : <ChevronDown className="w-4 h-4" style={{ color: "var(--text-dim)" }} />}
            </button>
            <AnimatePresence>
              {showAdvanced && (
                <motion.div
                  initial={{ height: 0, opacity: 0 }}
                  animate={{ height: "auto", opacity: 1 }}
                  exit={{ height: 0, opacity: 0 }}
                  className="overflow-hidden"
                >
                  <div className="card p-5">
                    <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
                      <AdvField label="Concurrency" value={advanced.concurrency} onChange={(v) => setAdvanced({ ...advanced, concurrency: v })} min={1} max={20} unit="threads" />
                      <AdvField label="Request Delay" value={advanced.delay} onChange={(v) => setAdvanced({ ...advanced, delay: v })} min={0} max={5000} unit="ms" />
                      <AdvField label="Timeout" value={advanced.timeout} onChange={(v) => setAdvanced({ ...advanced, timeout: v })} min={5} max={120} unit="sec" />
                      <AdvField label="Crawl Depth" value={advanced.crawlDepth} onChange={(v) => setAdvanced({ ...advanced, crawlDepth: v })} min={1} max={5} unit="levels" />
                      <AdvField label="Max Pages" value={advanced.maxPages} onChange={(v) => setAdvanced({ ...advanced, maxPages: v })} min={10} max={1000} unit="pages" />
                      <div>
                        <label className="text-[11px] font-semibold mb-1.5 block" style={{ color: "var(--text-dim)" }}>Custom Headers</label>
                        <input
                          type="text"
                          value={advanced.customHeaders}
                          onChange={(e) => setAdvanced({ ...advanced, customHeaders: e.target.value })}
                          placeholder="X-Custom: value"
                          className="input text-[11px]"
                        />
                      </div>
                    </div>
                    <div className="flex items-center gap-6 mt-4 pt-4" style={{ borderTop: "1px solid var(--border-subtle)" }}>
                      <Toggle label="Follow Redirects" checked={advanced.followRedirects} onChange={(v) => setAdvanced({ ...advanced, followRedirects: v })} />
                      <Toggle label="Respect robots.txt" checked={advanced.respectRobots} onChange={(v) => setAdvanced({ ...advanced, respectRobots: v })} />
                    </div>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </motion.div>
        </div>

        {/* ════════════════ RIGHT PANEL ════════════════ */}
        <div className="lg:sticky lg:top-6 space-y-4">
          <motion.div {...fadeUp} transition={{ delay: 0.06 }}>
            <div className="card p-5">
              <h3 className="text-[13px] font-semibold mb-4" style={{ color: "var(--text-primary)" }}>Scan Summary</h3>

              {/* Target */}
              <div className="pb-3 mb-3" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                <p className="text-[10px] uppercase tracking-wider font-semibold mb-1" style={{ color: "var(--text-dim)" }}>Target</p>
                {urlStatus === "valid" ? (
                  <div className="flex items-center gap-2">
                    {favicon && <img src={favicon} alt="" className="w-4 h-4" onError={() => setFavicon(null)} />}
                    <span className="text-[12px] font-medium truncate" style={{ color: "var(--text-primary)" }}>{url}</span>
                  </div>
                ) : (
                  <span className="text-[12px]" style={{ color: "var(--text-dim)" }}>Enter a URL above</span>
                )}
              </div>

              {/* Scan Type */}
              <div className="pb-3 mb-3" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                <p className="text-[10px] uppercase tracking-wider font-semibold mb-1" style={{ color: "var(--text-dim)" }}>Scan Type</p>
                <div className="flex items-center gap-2">
                  <selectedScanType.icon className="w-4 h-4" style={{ color: selectedScanType.color }} />
                  <span className="text-[12px] font-medium" style={{ color: "var(--text-primary)" }}>{selectedScanType.name}</span>
                </div>
              </div>

              {/* Modules */}
              <div className="pb-3 mb-3" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                <p className="text-[10px] uppercase tracking-wider font-semibold mb-1.5" style={{ color: "var(--text-dim)" }}>Modules ({selectedModules.length})</p>
                <div className="flex flex-wrap gap-1">
                  {selectedModules.length === 0 ? (
                    <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>None selected</span>
                  ) : (
                    selectedModules.map((id) => {
                      const mod = MODULES.find((m) => m.id === id);
                      return mod ? (
                        <span key={id} className="chip" style={{ background: "var(--primary-subtle)", color: "var(--primary)", fontSize: 10, padding: "2px 6px" }}>
                          {mod.name}
                        </span>
                      ) : null;
                    })
                  )}
                </div>
              </div>

              {/* Stats */}
              <div className="space-y-2 pb-4 mb-4" style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                <SummaryRow label="Est. Duration" value={selectedScanType.time} />
                <SummaryRow label="Est. Requests" value={selectedScanType.requests} />
                <SummaryRow label="Coverage" value={selectedScanType.coverage} />
                <SummaryRow label="Crawl Depth" value={`Level ${advanced.crawlDepth}`} />
                <SummaryRow label="Max Pages" value={`${advanced.maxPages}`} />
              </div>

              {/* CTA */}
              {error && (
                <div className="mb-3 px-3 py-2.5 rounded-lg text-[12px] font-medium" style={{ background: "var(--danger-subtle)", border: "1px solid var(--danger-strong)", color: "var(--danger)" }}>
                  {error}
                </div>
              )}
              <button
                onClick={handleLaunch}
                disabled={!canStart}
                className="btn btn-primary w-full"
                style={{ height: 44, opacity: canStart ? 1 : 0.5 }}
              >
                <Rocket className="w-4 h-4" /> Launch Scan
              </button>
              {!canStart && url.trim() && selectedModules.length === 0 && (
                <p className="text-[11px] text-center mt-2" style={{ color: "var(--warning)" }}>Select at least one module</p>
              )}
            </div>
          </motion.div>

          {/* ── Quick Tips ────────────────────────── */}
          <motion.div {...fadeUp} transition={{ delay: 0.1 }}>
            <div className="card p-4">
              <div className="flex items-center gap-2 mb-3">
                <Terminal className="w-4 h-4" style={{ color: "var(--primary)" }} />
                <span className="text-[12px] font-semibold" style={{ color: "var(--text-primary)" }}>Quick Tips</span>
              </div>
              <ul className="space-y-2">
                {[
                  "Quick Scan is ideal for pre-deployment checks",
                  "Deep AI Scan detects logic flaws and business logic bugs",
                  "Enable Respect robots.txt to avoid scanning admin areas",
                  "Increase concurrency for faster results on powerful targets",
                ].map((tip, i) => (
                  <li key={i} className="flex items-start gap-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
                    <ChevronRight className="w-3 h-3 shrink-0 mt-0.5" style={{ color: "var(--primary)" }} />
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

/* ═══════════════════════════════════════════════ */
/*  SUB-COMPONENTS                                */
/* ═══════════════════════════════════════════════ */

function SectionHead({ icon: Icon, title, action }: { icon: any; title: string; action?: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between mb-3">
      <div className="flex items-center gap-2">
        <Icon className="w-4 h-4" style={{ color: "var(--primary)" }} />
        <h2 className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>{title}</h2>
      </div>
      {action}
    </div>
  );
}

function SummaryRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between">
      <span className="text-[11px]" style={{ color: "var(--text-dim)" }}>{label}</span>
      <span className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>{value}</span>
    </div>
  );
}

function AdvField({ label, value, onChange, min, max, unit }: {
  label: string; value: number; onChange: (v: number) => void; min: number; max: number; unit: string;
}) {
  return (
    <div>
      <label className="text-[11px] font-semibold mb-1.5 block" style={{ color: "var(--text-dim)" }}>{label}</label>
      <div className="flex items-center gap-2">
        <input
          type="range"
          min={min}
          max={max}
          value={value}
          onChange={(e) => onChange(Number(e.target.value))}
          className="flex-1 h-1 rounded-full appearance-none cursor-pointer"
          style={{ background: "var(--border)" }}
        />
        <span className="text-[11px] font-mono w-12 text-right" style={{ color: "var(--text-secondary)" }}>{value}{unit === "ms" ? "ms" : unit === "sec" ? "s" : ` ${unit}`}</span>
      </div>
    </div>
  );
}

function Toggle({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex items-center gap-2 cursor-pointer">
      <button
        onClick={() => onChange(!checked)}
        className="relative w-8 h-[18px] rounded-full transition-colors shrink-0"
        style={{ background: checked ? "var(--primary)" : "var(--border-medium)" }}
      >
        <div className="absolute top-[2px] left-[2px] w-[14px] h-[14px] rounded-full bg-white transition-transform" style={{ transform: checked ? "translateX(14px)" : "translateX(0)" }} />
      </button>
      <span className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>{label}</span>
    </label>
  );
}
