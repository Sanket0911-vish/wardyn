export type ApiUser = {
  getIdToken: (forceRefresh?: boolean) => Promise<string>;
};

export type PlanDetails = {
  name: string;
  display_name: string;
  price_per_month_cents: number;
  scans_per_month: number;
  max_pages_per_scan: number;
  max_crawl_depth: number;
  allowed_policies: string[];
  concurrent_scans: number;
  allow_auth_scanning: boolean;
  features: string[];
};

export type PlansResponse = Record<string, PlanDetails>;

export type UsageResponse = {
  plan: string;
  plan_display?: string;
  scans_used: number;
  scans_limit: number | null;
  features?: string[];
  subscription_enabled: boolean;
  tos_accepted?: boolean;
  tos_version?: string;
};

export type SeverityKey = "critical" | "high" | "medium" | "low" | "info";

export type SeveritySummary = Record<SeverityKey, number>;

export type Vulnerability = {
  vuln_id: string;
  name: string;
  category: string;
  severity: SeverityKey | string;
  url: string;
  method: string;
  parameter: string;
  payload: string;
  evidence: string;
  description: string;
  impact: string;
  recommendation: string;
  scanner: string;
  confidence: string;
  raw_response_snippet: string;
  owasp_category: string;
  cvss_score: number;
  cvss_vector: string;
  cwe_id: string;
  validation_status: string;
  first_detected: string;
  remediation_status: string;
  assigned_owner: string;
  target_date: string;
  ticket_reference: string;
  evidence_refs: string[];
  evidence_hashes: string[];
};

export type RetestRecord = {
  vuln_id: string;
  original_evidence_ref: string;
  remediation_date: string;
  retest_date: string;
  result: string;
  evidence_ref: string;
  remaining_risk: string;
  closure_status: string;
};

export type AIAnalysis = {
  summary: string;
  risk_rating: string;
  attacker_narrative: string;
  attack_chains: string[];
  missed_attack_surfaces: string[];
  suggested_next_tests: string[];
  payload_ideas: string[];
  prioritized_vulns: string[];
  quick_wins: string[];
};

export type ScanReport = {
  scan_id: string;
  target_url: string;
  scan_start: string;
  scan_end: string;
  status: string;
  severity_summary: SeveritySummary;
  vulnerabilities: Vulnerability[];
  ai_analysis: AIAnalysis | null;
  errors: string[];
  client_name: string;
  application_name: string;
  assessment_type: string;
  assessment_period: string;
  prepared_by: string;
  reviewed_by: string;
  approved_by: string;
  roles_tested: string[];
  excluded_components: string[];
  testing_environment: string;
  retests: RetestRecord[];
  ai_risk_rating?: string;
  ai_summary?: string;
  progress?: number;
  scan_policy?: Record<string, unknown>;
  authorization_confirmed?: boolean;
};

export type FlatFinding = Vulnerability & {
  scan_id: string;
  target_url: string;
  scan_start: string;
};

export type FlatRetest = RetestRecord & {
  scan_id: string;
  target_url: string;
};

export const SEVERITIES: SeverityKey[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_META: Record<
  SeverityKey,
  { label: string; color: string; background: string }
> = {
  critical: { label: "Critical", color: "#f04452", background: "var(--sev-critical-bg)" },
  high: { label: "High", color: "#ff7849", background: "var(--sev-high-bg)" },
  medium: { label: "Medium", color: "#f5b942", background: "var(--sev-medium-bg)" },
  low: { label: "Low", color: "#4b9cf5", background: "var(--sev-low-bg)" },
  info: { label: "Info", color: "#94a3b8", background: "var(--sev-info-bg)" },
};

export const STATUS_META: Record<string, { label: string; color: string; background: string }> = {
  queued: { label: "Queued", color: "#94a3b8", background: "var(--bg-inset)" },
  preparing: { label: "Preparing", color: "#f5b942", background: "var(--warning-subtle)" },
  crawling: { label: "Crawling", color: "#00d5f2", background: "var(--primary-subtle)" },
  scanning: { label: "Scanning", color: "#3478f6", background: "var(--accent-subtle)" },
  analyzing: { label: "Analyzing", color: "#a78bfa", background: "rgba(167,139,250,0.12)" },
  completed: { label: "Completed", color: "#22c78a", background: "var(--success-subtle)" },
  failed: { label: "Failed", color: "#f04452", background: "var(--danger-subtle)" },
};

export const PHASES = ["queued", "crawling", "scanning", "analyzing", "completed"] as const;

export function statusMeta(status: string) {
  return (
    STATUS_META[status] ?? {
      label: status || "Unknown",
      color: "#94a3b8",
      background: "var(--bg-inset)",
    }
  );
}

export function isActiveStatus(status: string) {
  return ["queued", "preparing", "crawling", "scanning", "analyzing"].includes(status);
}

export function severityColor(severity: string) {
  const key = severity.toLowerCase() as SeverityKey;
  return SEVERITY_META[key]?.color ?? "#94a3b8";
}

export function severityBackground(severity: string) {
  const key = severity.toLowerCase() as SeverityKey;
  return SEVERITY_META[key]?.background ?? "var(--bg-inset)";
}

export function emptySeveritySummary(): SeveritySummary {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export function severitySummary(scan?: Partial<ScanReport> | null): SeveritySummary {
  const source = scan?.severity_summary ?? scan;
  const result = emptySeveritySummary();
  for (const key of SEVERITIES) {
    result[key] = Number((source as Record<string, unknown> | undefined)?.[key] ?? 0);
  }
  return result;
}

export function totalFindings(scan?: Partial<ScanReport> | null) {
  const sev = severitySummary(scan);
  return SEVERITIES.reduce((sum, key) => sum + sev[key], 0);
}

export function scoreOf(scan?: Partial<ScanReport> | null) {
  const sev = severitySummary(scan);
  const penalty = sev.critical * 70 + sev.high * 30 + sev.medium * 8 + sev.low * 2;
  return Math.max(0, Math.min(100, 100 - penalty));
}

export function gradeOf(score: number) {
  if (score >= 90) return { letter: "A", label: "Strong", color: "#22c78a" };
  if (score >= 75) return { letter: "B", label: "Good", color: "#00d5f2" };
  if (score >= 60) return { letter: "C", label: "Fair", color: "#f5b942" };
  if (score >= 40) return { letter: "D", label: "Weak", color: "#ff7849" };
  return { letter: "F", label: "Critical", color: "#f04452" };
}

export function timeAgo(iso?: string) {
  if (!iso) return "—";
  const minutes = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (!Number.isFinite(minutes)) return "—";
  if (minutes < 1) return "Just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(iso).toLocaleDateString("en-US", { month: "short", day: "numeric" });
}

export function formatDate(iso?: string) {
  if (!iso) return "Not recorded";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "Not recorded";
  return date.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
}

export function formatDateTime(iso?: string) {
  if (!iso) return "Not recorded";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "Not recorded";
  return date.toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function durationLabel(start?: string, end?: string) {
  if (!start) return "—";
  const finish = end ? new Date(end).getTime() : Date.now();
  const seconds = Math.max(0, Math.floor((finish - new Date(start).getTime()) / 1000));
  if (!Number.isFinite(seconds)) return "—";
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
}

export function hostOf(url?: string) {
  if (!url) return "Unknown target";
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}

export function shortId(id?: string) {
  return id ? `${id.slice(0, 8)}…` : "—";
}

export function titleCase(value?: string) {
  if (!value) return "Not recorded";
  return value.replace(/[_-]/g, " ").replace(/\b\w/g, (char) => char.toUpperCase());
}

export function flattenFindings(scans: ScanReport[]): FlatFinding[] {
  return scans.flatMap((scan) =>
    (scan.vulnerabilities ?? []).map((vuln) => ({
      ...vuln,
      scan_id: scan.scan_id,
      target_url: scan.target_url,
      scan_start: scan.scan_start,
    })),
  );
}

export function flattenRetests(scans: ScanReport[]): FlatRetest[] {
  return scans.flatMap((scan) =>
    (scan.retests ?? []).map((retest) => ({
      ...retest,
      scan_id: scan.scan_id,
      target_url: scan.target_url,
    })),
  );
}

export type TargetGroup = {
  host: string;
  scans: number;
  findings: number;
  critical: number;
  latest: string;
  score: number;
};

export function groupTargets(scans: ScanReport[]): TargetGroup[] {
  const groups = new Map<string, TargetGroup>();
  for (const scan of scans) {
    const host = hostOf(scan.target_url);
    const current = groups.get(host) ?? {
      host,
      scans: 0,
      findings: 0,
      critical: 0,
      latest: "",
      score: 0,
    };
    current.scans += 1;
    current.findings += totalFindings(scan);
    current.critical += severitySummary(scan).critical;
    if (!current.latest || new Date(scan.scan_start) > new Date(current.latest)) {
      current.latest = scan.scan_start;
      current.score = scoreOf(scan);
    }
    groups.set(host, current);
  }
  return Array.from(groups.values()).sort((a, b) => b.findings - a.findings);
}

export async function apiRequest<T>(
  user: ApiUser | null | undefined,
  path: string,
  init: RequestInit = {},
): Promise<T> {
  if (!user) throw new Error("Authentication required");
  const token = await user.getIdToken();
  const response = await fetch(`/api${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...init.headers,
    },
    credentials: "include",
  });
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const data = await response.json();
      if (data?.detail)
        detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
    } catch {
      try {
        const text = await response.text();
        if (text) detail = text.slice(0, 200);
      } catch {
        void 0;
      }
    }
    throw new Error(detail);
  }
  return (await response.json()) as T;
}

export async function fetchScans(user: ApiUser | null | undefined): Promise<ScanReport[]> {
  const data = await apiRequest<ScanReport[] | { scans: ScanReport[] }>(user, "/scans");
  return Array.isArray(data) ? data : (data.scans ?? []);
}

export async function fetchScan(user: ApiUser | null | undefined, id: string): Promise<ScanReport> {
  return apiRequest<ScanReport>(user, `/scan/${encodeURIComponent(id)}`);
}

export async function fetchPlans(user: ApiUser | null | undefined): Promise<PlansResponse> {
  return apiRequest<PlansResponse>(user, "/plans");
}

export async function fetchUsage(user: ApiUser | null | undefined): Promise<UsageResponse> {
  return apiRequest<UsageResponse>(user, "/me/usage");
}

export async function downloadFile(
  user: ApiUser | null | undefined,
  path: string,
  filename: string,
) {
  if (!user) return;
  const token = await user.getIdToken();
  const response = await fetch(`/api${path}`, {
    headers: { Authorization: `Bearer ${token}` },
    credentials: "include",
  });
  if (!response.ok) {
    let detail = `Download failed (${response.status})`;
    try {
      const data = await response.json();
      if (typeof data?.detail === "string") detail = data.detail;
      else if (typeof data?.message === "string") detail = data.message;
    } catch {
      try {
        const text = await response.text();
        if (text) detail = text.slice(0, 200);
      } catch {
        void 0;
      }
    }
    throw new Error(detail);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function sanitizeAssistantHtml(value: string) {
  return value
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<[^>]+>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}
